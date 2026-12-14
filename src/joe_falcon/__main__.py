# Entry point for the Compose service and its configuration and recovery commands.
import argparse
import fcntl
import logging
from pathlib import Path
import signal
import sqlite3
import threading

import requests

from .api import Falcon, Rejected, Sandbox, ServiceError, Throttled
from .config import Settings
from .worker import Worker, safe_error


def check_connection(settings):
    # Contact both services with the configured credentials and report each check in plain language.
    ok = True
    falcon = Falcon(settings)
    try:
        scopes = falcon.check_scopes()
        print(f"Falcon API {settings.base_url}: connected, region {falcon.region or 'unknown'}")
        for name, granted in scopes.items():
            print(f"  {name}: {'granted' if granted else 'MISSING'}")
            # Alerts: Write is only needed while comments are enabled.
            ok &= granted or (name == "Alerts: Write" and not settings.post_alert_comments)
    except (ServiceError, requests.RequestException) as exc:
        print(f"Falcon API {settings.base_url}: FAILED - {safe_error(exc)}")
        ok = False
    try:
        account = Sandbox(settings).account()
        daily = (account.get("quota") or {}).get("daily") or {}
        quota = f", {daily['remaining']} of {daily['limit']} daily submissions left" if "remaining" in daily else ""
        print(f"Joe Sandbox {settings.cloud_api_url}: connected, {account.get('type', 'unknown')} account{quota}")
    except Rejected as exc:
        print(f"Joe Sandbox {settings.cloud_api_url}: FAILED - API key rejected ({exc})")
        ok = False
    except (ServiceError, requests.RequestException, KeyError) as exc:
        print(f"Joe Sandbox {settings.cloud_api_url}: FAILED - {safe_error(exc)}")
        ok = False
    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description="Joe Sandbox Cloud connector for CrowdStrike Falcon")
    parser.add_argument("--config", default="config.toml")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("check-config", "check-connection", "run", "review"):
        commands.add_parser(name)
    resolve = commands.add_parser("resolve")
    resolve.add_argument("alert_id")
    resolve.add_argument("decision", help="Joe submission ID, posted, or retry")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        settings = Settings.load(args.config)
        if args.command == "check-config":
            print("Configuration valid.")
            return 0
        if args.command == "check-connection":
            return check_connection(settings)
        path = Path(settings.database_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(str(path) + ".lock", "a") as lock:
            # Review can inspect an active worker. Only one process may submit or resolve alerts.
            if args.command != "review":
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise ValueError("Connector is already running; stop it before resolving an alert") from None
            db = sqlite3.connect(path)
            try:
                worker = Worker(settings, Falcon(settings), Sandbox(settings), db)
                if args.command == "review":
                    for row in worker.review():
                        print(row["phase"], row["id"], row["digest"])
                elif args.command == "resolve":
                    worker.resolve(args.alert_id, args.decision)
                else:
                    # A stop signal wakes the polling loop or lets the current poll finish.
                    stop = threading.Event()
                    for sig in (signal.SIGTERM, signal.SIGINT):
                        signal.signal(sig, lambda *_: stop.set())
                    logging.info("Monitoring Falcon endpoint alerts")
                    # A rejected Joe Sandbox key would otherwise only show up as refused submissions.
                    try:
                        worker.sandbox.account()
                    except Rejected as exc:
                        logging.error("Joe Sandbox rejected the API key (%s); run check-connection", exc)
                    except (ServiceError, requests.RequestException, KeyError) as exc:
                        logging.warning("Could not check the Joe Sandbox account (%s)", safe_error(exc))
                    for row in worker.review():
                        logging.warning("Review interrupted %s for Falcon alert %s", row["phase"], row["id"])
                    while not stop.is_set():
                        delay = settings.poll_seconds
                        try:
                            # A rate-limited service pauses for the cycle; wait out its Retry-After before the next.
                            delay = max(delay, worker.tick() or 0)
                        except Throttled as exc:
                            delay = max(delay, exc.seconds)
                            logging.warning("%s", exc)
                        except Exception:  # noqa: BLE001 - keep the service alive; Docker restarts only 3 times
                            logging.exception("Unexpected error in polling cycle; retrying after %ss", delay)
                        stop.wait(delay)
            finally:
                db.close()
    except (ValueError, OSError, sqlite3.Error) as exc:
        parser.exit(1, f"{exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
