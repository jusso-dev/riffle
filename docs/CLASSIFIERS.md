# What Riffle recognises

Riffle looks for Australian identifiers, payment cards, lists of people, health information, passwords and keys, and PSPF protective markings. This guide says what each rule looks for, what it ignores, and which files Riffle can open.

- [How a match is confirmed](#how-a-match-is-confirmed)
- [Identifiers and payment details](#identifiers-and-payment-details)
- [Lists of people](#lists-of-people)
- [Passwords and keys](#passwords-and-keys)
- [Protective markings](#protective-markings)
- [Files Riffle can open](#files-riffle-can-open)
- [What Riffle keeps](#what-riffle-keeps)
- [Changing what is found](#changing-what-is-found)

## How a match is confirmed

A nine-digit number is not a tax file number just because it has nine digits. Riffle uses up to three checks:

1. **Checksum.** Where an identifier has an official check digit, the number must pass it.
2. **Context.** Words close by must fit, such as "TFN", "payroll" or "Medicare". In a table, the heading of the column decides, so a number in a column called `order_id` is not taken for a tax file number, even beside one that is.
   The numbers themselves can say more than the heading. When a column holds 12 or more different numbers and at least four in five pass the check for a tax file number or a Medicare number, that is what they are, whatever the column is called and even if it has no heading.
   Where nothing says what a number is, it is only taken for an identifier if a person wrote it out on its own. "Policy number 123 456 782", an amount, a part of a longer code and a row in a table of figures are left alone. In a column of ten or so numbers, most have to pass the check, so a column called `payroll_id` does not count because one number in eleven passes by chance.
3. **Shape.** A password or key must look like a real one. Placeholders such as `changeme` and `<password>`, examples from vendors' documentation, and references to a variable or vault are ignored.

A result says whether a check digit was confirmed.

## Identifiers and payment details

| Name | Rule | Checksum | What else it needs |
| --- | --- | --- | --- |
| Tax file number | `AU-TFN` | Yes | Words about tax or payroll |
| Medicare number | `AU-MEDICARE` | Yes | Words about Medicare, or the usual 4-5-1 spacing |
| Healthcare identifier | `AU-IHI` | Yes | Starts with 800360 |
| Healthcare provider ID | `AU-HPI` | Yes, except for prescriber numbers | Starts with 800361 or 800362. Medicare provider and PBS prescriber numbers need words that say so. |
| Centrelink number | `AU-CRN` | No | Nine digits and a letter, with words about Centrelink or Services Australia |
| DVA file number | `AU-DVA` | No | Words about veterans or a DVA card |
| NDIS number | `AU-NDIS` | No | Nine digits that start with 43, with words about the NDIS |
| Student identifier | `AU-STUDENT-USI` | Yes | The ten letters and digits of a Unique Student Identifier, with "USI" or "student identifier" close by. A super fund has a USI of its own, which is another kind. |
| Driver licence | `AU-DRIVER-LICENCE` | No | The format of a state or territory, with words about a licence |
| Passport number | `AU-PASSPORT` | No | The Australian format, with words about a passport or travel |
| Visa grant number | `AU-VISA-GRANT` | No | Thirteen digits, with words about visas |
| Bank account | `AU-BSB-ACCOUNT` | No | A BSB that belongs to a known bank with an account number near it, or a payment file for a bank (ABA) |
| Payment card | `PAYMENT-CARD-LUHN` | Yes | Words about cards, or the first digits of a known card scheme. Numbers that card companies publish for testing are ignored where the text says they are for testing. |
| Super fund USI | `AU-SUPER-USI` | For those based on an ABN | Words about superannuation |
| Director ID | `AU-DIN` | No | Starts with 036, with words about directors |
| ABN | `AU-ABN` | Yes | Words about an ABN, or the usual 2-3-3-3 spacing |
| ACN | `AU-ACN` | Yes | Words about a company number |

An ABN or ACN is public information. It is recorded so that you can see what an item is about, and carries a low severity.

## Lists of people

| Name | Rule | What it finds |
| --- | --- | --- |
| Contact details | `PII-CONTACT` | At least 10 different people in a table or a set of records, each with at least two of a name, an email address, a phone number, a date of birth and a street address |
| Health information | `PII-HEALTH` | In a table, at least 3 different people, each with a diagnosis, a medication, an allergy, a disability or something similar beside their name or number. In a letter or a report, one person with a date of birth or a health number, a condition or diagnosis, and at least two of: medicine, care, test results, and capacity for work |
| Ethnicity, religion or similar | `PII-SENSITIVE` | In a table, at least 3 different people, each with one of the other things that the Privacy Act calls sensitive: racial or ethnic origin (Aboriginal or Torres Strait Islander status included), political opinions or membership, religion, union membership, sexual orientation, or a criminal record. A blank, a "no" and a "prefer not to say" do not count. |

The headings must say what each value is, and the value must look right. Companies, products, servers, the authors of software and addresses on `example.com` do not count. Riffle does not look for these in ordinary sentences.

Every organisation keeps lists of people. One that holds contact details and nothing else is listed as sensitive under **Data**, and becomes a finding only if it is exposed or somewhere it should not be.

## Passwords and keys

| Name | Rule | What it finds |
| --- | --- | --- |
| AWS access key | `SECRET-AWS-ACCESS-KEY` | Access key IDs |
| AWS secret key | `SECRET-AWS-SECRET-KEY` | Secret keys, session tokens, and presigned links to S3 |
| Azure credential | `SECRET-AZURE-CREDENTIAL` | Connection strings for Storage, Service Bus, Event Hubs, Cosmos DB, App Configuration and SignalR, shared access signatures, Entra client secrets, and passwords written into PowerShell |
| Google service account key | `SECRET-GCP-SERVICE-ACCOUNT` | JSON key files |
| GitHub token | `SECRET-GITHUB-TOKEN` | Classic and fine-grained tokens |
| JSON web token | `SECRET-JWT` | Signed tokens, decoded to make sure that they are real |
| Private key | `SECRET-PEM-PRIVATE-KEY` | RSA, EC, SSH, PGP, PuTTY, OpenVPN, WireGuard, NATS and age keys, and KeePass, Java and PKCS#12 key stores. Public keys and certificates are ignored. |
| Database connection string | `SECRET-DB-CONNECTION-STRING` | Connection strings and password files for the common databases, and addresses with a password in them for mail, LDAP, FTP and message queues |
| API token | `SECRET-SAAS-API-TOKEN` | Tokens and passwords for well over 100 products, including the ones below. For any other product, a long random value named as an API key, a client secret or an access token. |
| Password | `SECRET-PASSWORD` | A password written beside the word for it, in settings, a table, a command or a note. What follows has to look like a password, so code, hashes, references to a vault and instructions are ignored. |

**API tokens, by kind**

| Kind | Examples |
| --- | --- |
| Australian services | MessageMedia, Campaign Monitor, ClickSend, Pin Payments, eWAY, Airwallex, Basiq, Australia Post, SafetyCulture, Deputy, Employment Hero, KeyPay, MYOB, Xero, Fastmail |
| Code and delivery | GitLab, Azure DevOps, Bitbucket, Jenkins, CircleCI, Buildkite, Octopus Deploy, Terraform Cloud, npm, PyPI, NuGet, Docker Hub, Artifactory, SonarQube |
| Cloud and hosting | Cloudflare, DigitalOcean, Google Cloud, Vercel, Netlify, Fly.io, Railway, Supabase, Databricks, Snowflake |
| AI services | OpenAI, Anthropic, Hugging Face, Groq, Mistral, Cohere, Replicate, DeepSeek |
| Messages and email | Slack, Microsoft Teams and Discord webhooks, Twilio, SendGrid, Mailgun, Mailchimp, Telegram |
| Payments | Stripe, Square, PayPal, Adyen, GoCardless, Plaid |
| Security and monitoring | HashiCorp Vault, 1Password, Bitwarden, Okta, Auth0, Datadog, New Relic, Sentry, Splunk, Grafana, PagerDuty |
| Settings files | `.netrc`, `.npmrc`, `.pypirc`, Docker and Kubernetes sign-in files, Maven settings, `.htpasswd`, Ansible variables, LDAP exports, and the secret keys of Django and Laravel |

Test keys and keys meant to be public, such as Stripe's `sk_test_` and `pk_live_`, are ignored.

## Protective markings

Riffle recognises `OFFICIAL`, `OFFICIAL: Sensitive`, `PROTECTED`, `SECRET` and `TOP SECRET`, with their caveats and information management markers, in:

- the header, footer or first lines of a document
- the `X-Protective-Marking` header of an email, or a marking in its subject
- Microsoft Purview sensitivity labels inside Office files
- the name of a file

A marking must be written as one. "The official website" and `SECRET_KEY` in code do not count.

If your Purview labels have names of your own, match each one to a PSPF level under **Policy and audit**.

## Files Riffle can open

| Kind | Formats |
| --- | --- |
| Office | `.docx`, `.xlsx`, `.xlsb`, `.pptx` and their templates and macro versions, Office 97 to 2003 files, OpenDocument files, and `.rtf`, with what they hold out of sight |
| PDF | Text, form fields and document properties. PDFs that anyone can open but not print or copy are read too. |
| Email and calendars | `.eml`, `.msg` and `.mbox` with their attachments, signed messages (`.p7m`), Outlook's `winmail.dat`, `.ics` and `.vcf` |
| Outlook archives | `.pst` and `.ost` files from every version of Outlook: messages, appointments, notes and contacts, with their attachments |
| OneNote | Sections of a notebook (`.one`), with the files attached to their pages and earlier versions of the text |
| Tables | `.csv`, `.tsv`, `.psv`, and tables in web pages and Markdown |
| Data | `.json`, `.jsonl`, `.xml`, `.yaml`, `.toml`, databases saved as `.sql` by MySQL, PostgreSQL and SQL Server, LDAP exports, Jupyter notebooks |
| Data files | Parquet, Avro, SQLite databases such as an app's own `.db` file, and Microsoft Access databases (`.mdb`, `.accdb`) from Access 97 on. Up to 40 of the documents kept in their columns, and all Access attachments, are opened too |
| Settings and code | `.env`, `.ini`, `.properties`, Terraform files and state, Bicep, Dockerfiles, web server and system service files, Windows registry exports, and source code of any kind |
| Archives | `.zip`, `.7z`, `.tar`, and files packed with gzip, bzip2, xz or Zstandard (`.gz`, `.bz2`, `.xz`, `.zst`), archives inside an email or another archive, and formats that are a ZIP file underneath, such as `.vsdx` and `.epub` |

Riffle inspects 2 MB of a text file, and opens documents, email and archives of up to 16 MB. In one archive it reads up to 1,000 files, 64 MB once unpacked. It reads the first rows of each table of a larger Parquet file or Access database, in the places listed under Outlook archives. Where a log, a table, a saved database or a JSON or XML export is larger, half of what Riffle reads is the start of it and the rest is pieces from all through it, up to its end. It does this in the same places. In a workbook with more rows than it reads, it takes the first rows and then others from all through the sheet. An item it did not read in full is listed as read in part, with the reason.

**Out of sight in Office files.** A chart pasted into a report brings its whole workbook with it, and a pivot table keeps the rows it was made from after their sheet is deleted. Riffle reads these, files placed in a document, hidden sheets, comments, text boxes, diagrams, form data, values kept from other workbooks, links, and the settings that a workbook uses to sign in to a database. It also reads the source of macros, where people leave passwords. It says so when a workbook has a data model (Power Pivot), which it cannot read.

**Tables in PDF files.** A PDF says where each piece of text goes and nothing about tables, so Riffle finds the columns by the clear space between them. A table that goes on over many pages keeps the headings from its first page. Where the text of one cell takes several lines, as in a very narrow column, a value can be left without its heading.

**Outlook archives.** A `.pst` or `.ost` file can be many gigabytes. Riffle finds the messages in it and fetches only those, whatever its size. It can do this in SharePoint, OneDrive, Google Drive, Box, Dropbox, WebDAV, Amazon S3, Azure Blob Storage, Google Cloud Storage and folders on the server. From other sources it opens archives of up to 16 MB. It reads up to 8 million characters and 4,000 attachments from one archive. When there is more, it reads messages from every part of the archive, old and new, and says how many it read. A password set in Outlook does not hide the contents from Riffle, or from anyone else who has the file. An archive is not read again until Outlook changes it.

**Every part of a file.** Riffle reads tables and settings by their headings and names, so that a number in one column is not taken for the kind in the next. It looks for the headings of a table, which can come after a title and notes, take two lines, or start again for another table further down. A text file can separate its columns with commas, semicolons, tabs, bars or spaces, and can have any ending. It then checks everything else in the file, such as comments, scripts and the attributes of a web page. A password in a line that was commented out is still found.

**How many.** Riffle counts each different value once for each item, however often it appears there. A file with one tax file number on every page counts as one, and a list of 10,000 people as 10,000. It keeps up to 50 of each kind as examples, with most characters hidden.

**Where.** For a file with parts, a finding names the parts that hold something and how much is in each: a sheet, with a note if it is hidden, a page, a slide, a table, a file in an archive, or a message and its attachments. It lists the 20 parts with the most in them.

**Text in pictures.** Riffle can read the text in photos and scans with [Tesseract](https://github.com/tesseract-ocr/tesseract), a program that you install beside it. This is off until you switch it on, as [the guide to running it](ARCHITECTURE.md#read-the-text-in-pictures) describes. It covers PNG, JPEG, GIF, BMP and TIFF files, scanned pages in a PDF, and pictures in Office files, email and archives, up to 40 in one file. Text recognition makes mistakes, most of all with handwriting and poor photos. A picture in which it can make out nothing is listed as read in part, and never as clean.

**What it cannot read.** Unless you switch that on, Riffle does not read text in pictures, so a scanned document without a text layer is not inspected. A PDF with some scanned pages is listed as read in part, with how many of its pages are pictures. So is a Word, PowerPoint or OpenDocument file that holds pictures and hardly any text, such as a pasted photo of a passport. Neither is a file that needs a password, a compressed or encrypted file of any other kind, or a compiled program, sound or video. These items are listed as not inspected, and never as clean.

## What Riffle keeps

- Every value is masked before it is stored. A value of more than 12 characters keeps its first and last four, such as `AKIA****3RT1`. A shorter one keeps two at each end, such as `12****82`. A value of 8 characters or fewer, a private key and a connection string are hidden completely.
- No hash of a value is stored. A tax file number has so few digits that a hash of one can be undone by trying them all.
- The text of a file is held in memory while it is read, and is never written to disk.

## Changing what is found

Under **Policy and audit** you can switch a rule off, add a rule of your own as a regular expression, skip paths, and ignore a rule in one place until a date. Items hidden this way are counted as hidden by policy, and never as fixed.

To see what Riffle makes of some text or a file, use **Try some text** in the console, or run `./Riffle.Server classify --file ./web.config`.

When a new version of Riffle changes a rule, the next scan inspects everything again, unchanged files included.
