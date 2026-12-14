![Joe Sandbox Cloud for CrowdStrike Falcon](docs/images/joe-sandbox-cloud-crowdstrike-falcon.png)

# Joe Sandbox Cloud for CrowdStrike Falcon Insight XDR

Investigate files associated with endpoint alerts directly in [CrowdStrike Falcon Insight XDR](https://www.crowdstrike.com/en-us/platform/endpoint-security/falcon-insight-xdr/). The connector retrieves the file from Falcon, verifies its SHA-256, and submits it to [Joe Sandbox Cloud](https://www.joesecurity.org/joe-sandbox-cloud). By default, it also requests [Joe Reverser](https://www.joesecurity.org/joe-reverser) analysis when your account includes it. Once the analyses finish, the connector posts their overall verdict, reported threat names, the highest available score, and a link to the submission on the original Falcon alert.

## Requirements

- A CrowdStrike Falcon Insight XDR tenant and a user who can create API clients. In the Falcon console, open **Support and resources → Resources and tools → API clients and keys** and select **Add new API client**. Under **API scopes**, select the following permissions. [CrowdStrike credential setup](https://developer.crowdstrike.com/falcon-mcp/getting-started/credentials/)

  | API scope | Permission | Used by the connector to |
  | --- | --- | --- |
  | Alerts | Read | Find endpoint alerts and their file hashes. |
  | Alerts | Write | Post the analysis result as an alert comment. Required when `post_alert_comments` is enabled (the default). |
  | Sample uploads | Read | Download the file associated with an alert’s SHA-256. |

- Falcon prevention that **blocks and quarantines** the files you want analyzed, through a prevention policy or an IOC with the **Block** action. Falcon offers a file for download only after quarantining it. For alerts where Falcon only detected the file, the connector retries for `sample_wait_minutes` and then skips the alert with the reason *Falcon did not quarantine this file*.
- A Joe Sandbox Cloud account with an API key that can submit files and read analysis results. Each distinct file uses one submission from the account's quota; alerts for the same file share it.
- A host with Docker Engine and Docker Compose, and outbound HTTPS access to both services.

## Install and start

1. From the connector directory, copy the configuration template.

   ```sh
   cp config.example.toml config.toml
   ```

2. In `config.toml`, enter the Falcon client ID, client secret, and your Falcon region’s API base URL under `[crowdstrike]`.

3. In Joe Sandbox Cloud, open **User Settings → API Key**. Enter the key as `cloud_api_key` under `[joe_sandbox]`. Keep the configuration readable by the container user (UID 10001) and private to your deployment.

   ![Joe Sandbox Cloud account menu showing User Settings and API Key](docs/images/joe-sandbox-cloud-api-key.png)

   To keep credentials out of the file, leave them empty in `config.toml` and set `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET` and `JOE_SANDBOX_API_KEY` in the environment of `docker compose`, for example from your secrets manager. A non-empty environment value takes precedence over `config.toml`.

### Start the connector

```sh
docker compose build
docker compose run --rm connector check-config
docker compose run --rm connector check-connection
docker compose up -d connector
```

The configuration check validates local settings. The connection check signs in to both services and reports each Falcon API scope, the Falcon region and the Joe Sandbox account type and daily quota; it exits with a nonzero status if anything the configuration needs is missing. The running service connects to both accounts. The Compose volume preserves alert history and pending submissions across restarts. Use a separate deployment and volume for each Falcon tenant.

## Verify the installation

1. Open a recent Falcon endpoint alert with a file SHA-256. In the connector logs, look for its Falcon alert ID and the Joe Sandbox submission ID.

   ```sh
   docker compose logs --tail=100 connector
   ```

   A status line such as `Alerts: waiting for file 0, analysing 2, commenting 0, done 25, skipped 6, awaiting review 0` appears whenever the counts change, and at least every 10 minutes.

2. With alert comments enabled, open that alert’s comments in Falcon after the analysis finishes. Look for **Joe Sandbox Cloud Verdict** and follow its report link. With comments disabled, open the submission in Joe Sandbox Cloud using the submission ID from the logs.

   ![Synthetic Falcon Status log example showing one Joe Sandbox comment with a Malicious verdict, the threat name Emotet, a score of 95/100, and the submission link](docs/images/falcon-status-log-example.png)

3. Under **Resulting analyses**, select **Full Report** for the sandbox or Joe Reverser analysis you want to inspect.

### Test without a Falcon tenant

From the connector directory, run the offline suite with Python 3.11 or newer, `requests`, and OpenSSL installed.

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The suite also covers retries, lost-reply recovery, rate limits, quota handling and configuration. To scan the production code for common security issues, run `bandit -c pyproject.toml -r .`. The HTTPS test starts a [local Falcon mock](tests/falcon_mock.py) and uses a simulated Joe Sandbox result. It checks that two alerts referencing the same harmless file produce one submission and that each alert receives the expected comment when Joe Reverser finishes. You can run the mock separately with `python3 tests/falcon_mock.py --cert CERT.pem --key KEY.pem`. Use a certificate valid for `127.0.0.1`. The mock listens on port 8443 and accepts the test credentials `mock-client` and `mock-secret`. To inspect posted comments, send an authenticated GET to `/mock/comments`.

## Falcon alert comments

By default, the connector posts one comment for a completed result. For example:

```text
Joe Sandbox Cloud Verdict: Malicious
Threat name: Emotet
Score: 95/100
Report: https://jbxcloud.joesecurity.org/submission/6133578
```

In Joe Sandbox Cloud, every submission from the connector carries the tag `CrowdStrike Falcon` and the comment `CrowdStrike Falcon SHA-256 <hash>`, so you can filter or search for them.

## Interruptions and recovery

The connector records each step before it writes to either service, so a restart never repeats a completed submission or comment. It handles interruptions as follows:

| Situation | Behaviour |
| --- | --- |
| Joe Sandbox cannot be reached (connection refused, DNS failure, connect timeout) | Nothing was sent. Uploads and polling pause and retry with growing delays up to 15 minutes; no files are downloaded from Falcon meanwhile. The outage and the recovery are each logged once. |
| The reply to an upload is lost (timeout or server error after sending) | On each cycle the connector searches Joe Sandbox for the file's SHA-256 with its `CrowdStrike Falcon SHA-256 <hash>` comment. A match is attached to the alert; if none appears within 10 minutes, the file is sent again. |
| The reply to a Falcon comment is lost | On each cycle the connector reads the alert's comments. A match marks the alert done; a comment that has not appeared within 5 minutes is posted again. |
| Joe Sandbox refuses a file (for example invalid key or unsupported type) | Retried with growing delays up to one hour, shared by every alert for that file. After 5 refusals the alerts are skipped and the connector logs an error with Joe Sandbox's reason. |
| Joe Sandbox submission quota is used up | Uploads pause until the quota resets; polling and comments continue. |
| A service returns HTTP 429 | Only that service pauses for the rest of the cycle; the next cycle starts after its `Retry-After`. |
| Falcon expires its token early (for example after the host sleeps) | The token is renewed and the request retried once. |
| An unexpected error | Logged once with a traceback; other alerts keep processing. |

### Manual review

When the connector cannot decide whether an interrupted write arrived, it holds the operation to prevent duplicates. List held operations with `docker compose run --rm connector review`. For a **sending** entry, search Joe Sandbox for the SHA-256, the comment `CrowdStrike Falcon SHA-256 <hash>` or the tag `CrowdStrike Falcon`. For a **posting** entry, check the alert's comments. Stop the service before recording your decision:

```sh
docker compose stop connector
docker compose run --rm connector resolve ALERT_ID DECISION
docker compose up -d connector
```

Replace `DECISION` with the existing Joe Sandbox submission ID, or with `posted` if the Falcon comment arrived. Use `retry` only after confirming that the original operation did not succeed.

## Troubleshooting

| Log message | Cause and fix |
| --- | --- |
| `Falcon rejected the API client credentials` | The client ID or secret is wrong, or the API client was deleted. Correct them and run `check-connection`. |
| `base_url does not match this tenant's Falcon region` | Set `base_url` to the URL the message names for your region. |
| `HTTP 403 from GET /samples/entities/samples/v3` | The API client lacks the **Sample uploads: Read** scope. |
| `Falcon did not quarantine this file` | Falcon detected the file without quarantining it, so it is not available for download. See Requirements. |
| `Joe Sandbox rejected SHA-256 … attempt N of 5` | Joe Sandbox refused the upload, for example because of the API key, quota or file type. The connector retries with growing delays, up to one hour. |
| `Joe Sandbox rejected the file 5 times` | Logged as an error; the alerts for that file are skipped. Fix the cause shown in the message; new alerts for the file are submitted again. |
| `Joe Sandbox unreachable … nothing was sent` | Joe Sandbox or the network path is down. Uploads and polling pause and resume automatically; `Joe Sandbox reachable again` confirms recovery. |
| `Joe Sandbox submission quota is used up` | Uploads pause until the account quota resets; polling and comments continue. |
| `… rate limit reached` | Only the named service pauses until the next cycle, after its `Retry-After`; other work continues. |
| `Could not reconcile Falcon alert …` | The connector could not tell whether an interrupted upload arrived. Follow the review steps above. |
| `Comment not found on Falcon alert … posting it again` | A comment whose reply was lost never reached the alert, so it is sent again. |
| `Unexpected error while …; continuing` | An unforeseen error, logged once with a traceback. Other alerts keep processing; report the traceback to the maintainers. |

Each repeated discovery failure is logged once, with a matching message when discovery recovers.

## Upgrading

Rebuild and restart with the same Compose volume. On first start, version 0.2.0 adds its new columns to the existing state database and keeps all alert history, so completed alerts are not submitted or commented again. Existing `config.toml` files work unchanged; `discovery_overlap_minutes` is optional. No new Falcon API scopes are needed.

```sh
docker compose build
docker compose run --rm connector check-connection
docker compose up -d connector
```

## Configuration options

### `[crowdstrike]`

| Option | Description |
| --- | --- |
| `base_url` | Falcon API URL for your tenant’s region. The default is US-1 (`https://api.crowdstrike.com`). |
| `client_id`, `client_secret` | Credentials for the Falcon API client. |
| `initial_lookback_hours` | How far back to search on the first start with an empty state volume. Default: 24 hours. |
| `discovery_overlap_minutes` | How far each search reaches back before the previous one, to catch alerts that Falcon indexes late. Default: 30 minutes. |
| `post_alert_comments` | Defaults to `true`. Posts the completed analysis result on the original Falcon alert. Set to `false` to continue analyzing files and view results in Joe Sandbox Cloud without posting to Falcon. |

### `[joe_sandbox]`

| Option | Description |
| --- | --- |
| `cloud_api_url` | Joe Sandbox Cloud API address, including `/api`. |
| `cloud_api_key` | Key for submitting files and reading analysis results. |
| `report_base_url` | Customer-facing Joe Sandbox Cloud address used for the report links in Falcon. |
| `enable_reverser` | Defaults to `true`. Requests Joe Reverser alongside sandbox analysis. If your account does not include it, the connector continues with sandbox analysis alone. Set to `false` to disable it for new submissions. |

### `[connection]`

| Option | Description |
| --- | --- |
| `timeout_seconds` | Network request timeout. Default: 60 seconds. |
| `proxy_url` | Optional outbound HTTP or HTTPS proxy for both services. Empty uses direct connections. |

### `[service]`

| Option | Description |
| --- | --- |
| `poll_seconds` | Time between checks for alerts, files, and results. Default: 60 seconds. |
| `sample_wait_minutes` | How long to retry a file that Falcon reports as missing after the alert is first discovered. Default: 60 minutes. |
| `max_file_mb` | Maximum download size per file. The default is 200 MiB. |
| `database_path` | SQLite file for alert progress. The default, `/data/state.sqlite3`, is in the persistent Compose volume. |
