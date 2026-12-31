![Riffle. Know what sensitive data you hold, and who can reach it. The overview screen shows a posture score, findings by severity, what was found and how it is exposed.](docs/images/riffle.png)

# Riffle

Riffle finds sensitive Australian data in your storage, shows who can reach it, and relates it to Australian obligations. It runs entirely in your own environment and only reads.

- **Finds** tax file numbers, Medicare numbers, healthcare identifiers, licences, passports, bank details, customer lists, health information, credentials and PSPF protective markings. Most identifiers are confirmed with their official checksum.
- **Reads** 74 kinds of source, including SharePoint and OneDrive, Amazon S3, Azure Blob Storage, file shares, databases, code and chat. It opens Office files, PDFs, OneNote sections, email, Outlook archives and other archives, old formats included, and data files such as Parquet, SQLite and Microsoft Access.
- **Shows who can reach each item**, through nested groups, roles, public links and other organisations.
- **Points out shadow data**, such as copies, old exports, and marked documents in the wrong place.
- **Relates findings to obligations** in the Privacy Act, PSPF, ISM, APRA standards and nine other frameworks, with citations checked against the published text.
- **Says what it could not see.** A source that cannot be read is never reported as clean.

[![Who can open your payroll file? Play the 47-second Riffle film](docs/film/cover.png)](https://films.middler.io/riffle)

[Watch the 47-second film](https://films.middler.io/riffle) to see how Riffle traces a public SharePoint link to a payroll file and shows your team how to restrict access. [Download the film and captions](docs/film/README.md).

## What it looks like

Each finding says where the item is, what it holds, who can get in and how to fix it. Values are always masked.

![A finding open beside the list of findings, with its location, exposure, masked examples and the people who can reach it.](docs/images/finding.webp)

**Who can reach it** follows access through groups, roles and links to the people behind them. Red is anyone without signing in, and orange is someone outside the organisation.

![A map from people, through groups, to the sensitive items they can reach.](docs/images/access.webp)

These screens show the sample data that comes with Riffle.

## Try it

You need Docker.

```bash
docker compose up --build
```

Open `http://127.0.0.1:8787`. This starts with made-up sample data and no sign-in, and only your own computer can reach it. Results that include sample data say so.

## Set it up for real use

1. Copy `.env.example` to `.env` and set these:

   | Setting | What to do |
   | --- | --- |
   | `RIFFLE_API_KEY` | A long random value. People sign in to the console with it, and it can change things. |
   | `RIFFLE_READONLY_API_KEY` | Optional. A second key for auditors, which can only view. |
   | `RIFFLE_ALLOW_UNAUTHENTICATED_NON_LOOPBACK` | `false` |
   | `RIFFLE_BOOTSTRAP_DEMO` | `false`, so no sample data is loaded |
   | `RIFFLE_ORG_NAME` | Your organisation's name, for reports |
   | `RIFFLE_ALLOWED_HOSTS` | The host name people use, if you put Riffle behind a reverse proxy |

2. Add any secrets your sources need to the same file, such as `RIFFLE_M365_CLIENT_SECRET`. In Riffle you enter the name of the variable, never the secret.
3. Run `docker compose up --build -d`, open the console and sign in.
4. Under **Sources**, add a source and choose **Test**, then **Scan**.
5. Under **Policy and audit**, choose the frameworks that apply to you and when to scan.

Riffle listens on this computer only. To let others in, put a reverse proxy with HTTPS in front of it.

[Connectors](docs/CONNECTORS.md) lists the least access each source needs.

Allow 1 GB of memory. That is enough to scan 40,000 files, report 20,000 findings, and export and check all the evidence.

## Use it from the command line

The server is also a command line tool, which needs no server running.

```bash
# Scan a folder and write a report
./Riffle.Server scan --path ./shared --format html --out report.html

# Fail a build if a repository, including its history, holds a high-risk secret
./Riffle.Server scan --git . --format sarif --fail-on high --out riffle.sarif

# Check one file
./Riffle.Server classify --file ./web.config --fail-on high

# Check that an assessor pack or the audit log has not been changed
./Riffle.Server pack-verify --zip ./riffle-assessor-pack.zip
./Riffle.Server audit-verify --db ./data/riffle.db
```

A check that fails exits with code 3, and a file that has been changed with code 2. Anything that stops a check from being made, such as a mistyped option, exits with code 1 and is never a pass. Run `./Riffle.Server help` for every command.

## Build it

You need the .NET 11 SDK and Node.js 22 or later.

```bash
cd frontend && npm ci && npm run build && cd ..
dotnet test Riffle.slnx
dotnet publish src/Riffle.Server/Riffle.Server.csproj -c Release -o publish
./publish/Riffle.Server serve --bootstrap-demo
```

`./scripts/smoke-test-aot.sh` runs the published program end to end.

To work on the console, run the server with `dotnet run --project src/Riffle.Server -- serve --bootstrap-demo`, then `npm run dev` in `frontend`, and open `http://localhost:5173`.

## How it protects your data

- **It only reads.** Connectors list items and settings, and read a limited part of each file.
- **It keeps no secrets or identifiers.** Matches are masked before they are stored. Tests check the database file itself for leaks.
- **It sends nothing out.** There is no telemetry, and the console loads nothing from other sites. Riffle contacts only the sources you add, and a webhook if you set one.
- **It keeps a record.** Scans, changes and exports go into an audit log in which each entry carries the hash of the one before, so an edit shows.
- **It signs evidence.** Anyone can check that a report has not been changed since it left Riffle, [without access to your server](docs/ARCHITECTURE.md#evidence-that-can-be-checked).
- **It is locked down.** The container runs without extra privileges on a read-only file system. The server refuses to listen on a network without a key unless you tell it to.

## Documentation

- [Architecture and embedding](docs/ARCHITECTURE.md)
- [What Riffle recognises](docs/CLASSIFIERS.md)
- [Connectors and the access they need](docs/CONNECTORS.md)
- [Compliance mapping](docs/COMPLIANCE_MAPPING.md)
