# Architecture

Riffle is one program with a web console. It is written in C# for .NET 11, compiled ahead of time to a single native file, and stores everything in one SQLite database.

| Project | What it does |
| --- | --- |
| `Riffle.Core` | Records shared by every part, JSON serialisation, masking, and the compliance catalogue |
| `Riffle.Classifiers` | Reads document formats, and recognises identifiers, credentials and protective markings |
| `Riffle.Connectors` | Read-only access to each kind of source |
| `Riffle.Engine` | Scanning, access and exposure analysis, risk scores, findings, storage and reports |
| `Riffle.Server` | The HTTP API, sign-in, the console's files, and the command line |
| `frontend` | The console, in React and Tailwind CSS |

The backend uses no runtime reflection, because ahead-of-time compilation does not allow it. A new type sent over the API must be added to `RiffleJsonContext`.

## What a scan does

1. **List** the items, permissions and groups in each source, four sources at a time.
2. **Read** part of each item. If its content has not changed since the last scan, the last result is reused.
3. **Recognise** identifiers, credentials and markings, confirm checksums, and mask every match.
4. **Work out exposure** for every item, changed or not: public access, sharing, encryption and location.
5. **Find shadow data** by comparing content across every source.
6. **Work out access** by following groups and roles to each person.
7. **Score** each item from 0 to 100, and open, update or close its finding. Notes, owners and decisions are kept.
8. **Store** the results, and add to the audit log.

A scan runs in the background. `POST /api/v1/scans?wait=false` starts one, `GET /api/v1/scans/progress` follows it, and `POST /api/v1/scans/cancel` stops it. A cancelled scan leaves the last results in place.

## Scan coverage

A scanner that loses access to its data must not report that the data has been fixed. Riffle records what each scan could and could not observe, and treats absence as evidence only when it was in a position to see.

| Situation | What Riffle does |
| --- | --- |
| A source fails completely (expired credential, unreachable host, unmounted share) | Other sources are still scanned. The failed source keeps its last known items, marked `carried-forward`, and its findings stay open. |
| Part of a listing fails, including a failure the connector skipped over | The source is reported as `partial`. Items that were not listed are carried forward. |
| An item is listed but cannot be read | It is marked `unreadable` and keeps its last known classification. |
| A source that held items suddenly returns none | Findings are held until a second consecutive scan confirms it. |
| A scan covers only selected sources | The rest of the workspace stays in view from its last observation. A source that failed last time is still reported as failed. |
| A source has never been scanned | It is reported as `never-observed`, and controls are not verified until it has been. |
| Every targeted source fails | The scan is recorded as `failed` (HTTP 502) and the last completed snapshot remains in place. |
| The process stops mid-scan | The scan is closed as `failed` at next startup. |

Each scan record carries `sourceOutcomes`, one per enabled source, listing its status and any gaps. Gaps have a scope: `inventory` (which items exist), `content` (what is inside them), `posture` (public access, encryption), or `identity` (group and role membership). HTTP failures are observed at the transport layer by `CoverageRecorder`, so they are recorded even when a connector ignores them. A `404` on an optional setting is a valid answer and is not a gap.

Findings close automatically only when the source was fully listed and the item is gone, or when the item was seen and no longer warrants a finding. An accepted risk reopens if the item gains a new type of exposure, because the decision covered the access that existed at the time.

The last known inventory of each source is stored in `source_inventories`. Connector metadata and tags are stripped first, because connectors can hold raw content there while scanning.

Incremental scans reuse a classification only when the content hash and `ClassifierRuleset.Version` both match. The version is derived from the classifier sources at build time, so improved rules always reach unchanged files.

## Who can reach what

`AccessIndex` answers this for every sensitive item. Most items in a library or bucket share the same permissions, so it groups them and works out each group once. It follows nested groups and copes with groups that contain each other.

The graph in the console is drawn from the riskiest part of the index and has a size limit. Exports and detail pages use the whole index.

## Scores

An item's score adds how sensitive its content is, how exposed it is, and whether it is shadow data. The posture score summarises open findings, from 1 to 100, where higher is better. Each finding takes a share of what is left, so every fix moves the score: one open critical finding gives 79, three give 56, and ten give 27.

## Evidence that can be checked

A checksum shows that a file was damaged, and not that someone changed it, because whoever changes a file can work out its checksum again. So Riffle signs evidence files and assessor packs.

- On its first start Riffle makes a private key, in `signing-key.pem` beside the database, that only its own account can read. To use another, set `RIFFLE_SIGNING_KEY_FILE` to a P-256 private key in PEM form. Back up the key with the database. If it is lost, Riffle makes another and records that in the audit log.
- The console shows a short form of the public key under **Compliance and reports**, and `GET /api/v1/evidence/key` returns the whole of it. Give the short form to your assessor by another route than the evidence, such as by phone.
- Anyone can check a file, with no server and no access to yours:

  ```bash
  ./Riffle.Server pack-verify --zip riffle-assessor-pack.zip --key "3F2A 91BC ..."
  ./Riffle.Server verify-signature --file riffle-evidence.json --key "3F2A 91BC ..."
  ```

An assessor pack can also be checked with OpenSSL alone. `manifest.json` holds the SHA-256 of every other file, and `signature.json` holds an ECDSA signature over the text `riffle-assessor-pack:` followed by the SHA-256 of `manifest.json`:

```bash
jq -r .publicKey signature.json > key.pem
jq -r .value signature.json | base64 -d > signature.der
printf 'riffle-assessor-pack:%s' "$(sha256sum manifest.json | cut -d' ' -f1)" |
  openssl dgst -sha256 -verify key.pem -signature signature.der
```

The short form is the first 32 characters of the SHA-256 of the public key in DER form.

An evidence file starts with its checksum, `manifestSha256`, and ends with its signature. The checksum is of the exact text of everything in between, as one JSON object. So the check finds anything changed, added or taken out, and saving the file again from an editor can be enough to fail it. The signature covers the text `riffle-evidence:` followed by the checksum.

The audit log works differently. Each entry holds the hash of the one before it, which shows when an entry was changed or removed. It does not stop someone who can write to the database from making the whole log again, so export it or an assessor pack regularly. Both the copy in the pack and its signature are then out of that person's reach.

## Sign-in and security

- `RIFFLE_API_KEY` allows changes and `RIFFLE_READONLY_API_KEY` allows viewing. Send either as `Authorization: Bearer` or `X-API-Key`.
- The console exchanges a key for a session cookie that scripts cannot read. Sessions live in memory, so a restart signs everyone out.
- Requests that change something must come from the console's own address, and the host name must be one Riffle expects. Add others to `RIFFLE_ALLOWED_HOSTS`.
- `RIFFLE_MAX_BODY_BYTES` limits the size of a request, and `RIFFLE_RATE_LIMIT_RPM` limits how many a client can make. Evidence sent to be checked can be up to 256 MB, and the command line has no limit.
- A setting that cannot be used, such as a scan interval of 2 minutes, stops Riffle starting.

## Read the text in pictures

Riffle can read photos and scans with Tesseract. It is off by default, because it runs another program on files that can come from anyone, and takes a second or more for each picture.

1. Install Tesseract on the computer that runs Riffle. On Debian and Ubuntu, that is `apt-get install tesseract-ocr`. For the container, build an image of your own:

   ```dockerfile
   FROM riffle
   USER root
   RUN apt-get update && apt-get install -y --no-install-recommends tesseract-ocr && rm -rf /var/lib/apt/lists/*
   USER riffle
   ENV RIFFLE_TESSERACT=/usr/bin/tesseract
   ```

2. Set `RIFFLE_TESSERACT` to the full path of the program. For other languages, install them and name them in `RIFFLE_TESSERACT_LANGUAGE`, such as `eng+vie`.
3. Start Riffle. It stops with the reason if the program or a language is missing. The next scan checks every file again.

What limits it:

- Each picture goes to a process of its own, through a pipe. The process gets none of Riffle's settings, keys or passwords, and never learns the name of the file.
- Riffle reads the size of a picture before anything opens it, and refuses one that is over 20 MB or 70 million dots.
- The process is stopped after 45 seconds. On Linux and macOS it cannot write files, and on Linux it cannot use more than 2 GB of memory.
- On Linux it is cut off from the network, where the system allows that. Most container platforms do not, and Riffle says so when it starts. There, keep the container itself from reaching the internet.
- At most four run at once, and Riffle reads up to 40 pictures from one file.

## Use it inside a compliance platform

Run Riffle beside the platform on an internal network, or use the command line for one-off scans.

| Need | How |
| --- | --- |
| Keep customers apart | Send `X-Riffle-Workspace: <id>` with every request. Each workspace has its own sources, findings, policy and audit log. |
| Fetch results as checks | `GET /api/v1/alignr/checks` returns `CheckResult[]`. A control passes only if every source was observed. |
| Fetch everything at once | `GET /api/v1/alignr/snapshot` holds totals, control results, checks and top identities, with no personal information. |
| Attach evidence | `GET /api/v1/alignr/assessor-pack` returns a ZIP with a checksum for each file. |
| Look across customers | `GET /api/v1/fleet/summary`, `irap-summary` and `residency-summary` |
| Move settings between sites | `GET` and `POST /api/v1/workspace/config-bundle`. Secrets are never included. |
| Remove a customer | `DELETE /api/v1/workspaces/{id}` |
| Scan on a schedule | Set a time and days for each workspace under **Policy and audit**, or as `schedule` in the policy. For the workspaces without one, `RIFFLE_SCAN_INTERVAL_MINUTES` scans every so many minutes. |
| Raise alerts | Under **Policy and audit**, choose Slack, Microsoft Teams or JSON, and name the environment variable that holds the address. Riffle sends new and worse findings, changes in who can reach an item, a scan that fails, and a source it can no longer read. Matches are masked, and JSON is signed if you name a secret. |
| Watch it | `GET /api/v1/metrics` for Prometheus |
| Store data elsewhere | Implement `IRiffleStore` when hosting the engine in another .NET program. |

Most `GET` responses carry an `ETag`, so an unchanged result costs a `304`. `GET /api/v1/openapi.json` describes every endpoint.
