# Connectors and the access they need

Riffle reads 74 kinds of source. This guide says, for each one, what Riffle reads, the least access to give it, and what it leaves out.

- [Before you start](#before-you-start)
- [Signing in to Microsoft, AWS and Google](#signing-in-to-microsoft-aws-and-google)
- [Files and documents](#files-and-documents)
- [Cloud storage](#cloud-storage)
- [Databases and warehouses](#databases-and-warehouses)
- [Code and delivery](#code-and-delivery)
- [Messages and service desks](#messages-and-service-desks)
- [Platforms and configuration](#platforms-and-configuration)
- [Cloud service settings](#cloud-service-settings)
- [Setting names for the API](#setting-names-for-the-api)

## Before you start

**Give Riffle its own account.** Do not reuse a person's account or an administrator's. Riffle never writes, so an account that can only read is always enough.

**Keep secrets out of Riffle.** Put each token or password in an environment variable on the server, and enter the name of that variable in Riffle. Where a source takes a user name and password in one variable, write it as `user:password`.

**Start small.** If something is refused, Riffle carries on, lists what it could not see under the source, and marks the source as partly read. It never reports a refused item as clean. You can begin with less access than this guide suggests and add what turns out to be missing.

**Say where the source is hosted.** AWS, Azure and Google Cloud say where data is held, and so does Microsoft 365 if your tenant spans several locations. For any other source, choose the location when you add it. Until you do, reports show the location as not confirmed. Riffle never assumes that a source is in Australia.

**Know the limits.**

- Riffle lists up to 5,000 items in each library, bucket or similar, unless you raise the limit on the source. It says so when it stops there.
- It inspects 2 MB of a text file: all of a smaller one, and pieces from all through a larger one in the sources that allow it. It opens Office files, PDFs, email and archives of up to 16 MB in full. It reads larger Outlook archives, Access databases and Parquet files a piece at a time, in these sources: folders, SharePoint, OneDrive, Google Drive, Box, Dropbox, WebDAV, and storage in AWS, Azure and Google Cloud. An item it did not read in full is listed as read in part.
- It reads the first rows of each table, 200 unless you change it, and says that the table was only sampled. Many databases say how many rows a table has. Riffle shows that number, and the breach assessment uses it to estimate how many people the rest of the table is about.
- Compiled programs, pictures, sound and video are listed as not inspected, and not downloaded. A photo of a passport is one of these, so look through them.

**"Public" means without signing in.** Riffle calls an item public only if someone with no account can read it. Something every member of staff can open is reported as open to the whole organisation. A database that accepts connections from any network but still asks for a password is reported as open to the internet, which is a separate and lesser concern.

## Signing in to Microsoft, AWS and Google

### Microsoft 365 and Azure

| Way to sign in | What to enter |
| --- | --- |
| Managed identity, when Riffle runs in Azure | Nothing, or the client ID of a user-assigned identity |
| Workload identity, when Riffle runs in Azure Kubernetes Service | Nothing |
| App registration with a certificate | Tenant ID, client ID, and the path of a PEM file that holds the certificate and its private key |
| App registration with a client secret | Tenant ID, client ID, and the variable that holds the secret |

Prefer the first three, because no shared secret has to exist. Most of the Azure connectors also accept a ready-made token in a variable. A token like that cannot look people up, so they appear by number and groups appear without their members.

To show names and the members of groups, give the identity these Microsoft Graph application permissions: `User.Read.All`, `GroupMember.Read.All` and `Application.Read.All`.

### AWS

Attach a role to the machine or container that runs Riffle, so that no long-lived key has to exist. Riffle looks for `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` first, then for an EKS, ECS or EC2 role. To scan another account, enter the ARN of a role that can only read, with its external ID if it has one.

Every AWS connector uses these permissions to look in each region and to work out who has access:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "RiffleAccessAndRegions",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "ec2:DescribeRegions",
        "iam:GetAccountAuthorizationDetails"
      ],
      "Resource": "*"
    }
  ]
}
```

Without `iam:GetAccountAuthorizationDetails`, Riffle tries `iam:ListGroups`, `iam:GetGroup` and `iam:ListRoles`. These show who is in each group, but not what each person can reach.

Riffle does not evaluate permission boundaries, session policies or service control policies, so it shows the widest access that the policies it reads would allow.

### Google Cloud

Use the identity Riffle runs as, or put a service account key in a variable. An access token also works, but stops after about an hour.

Every Google Cloud connector needs `resourcemanager.projects.getIamPolicy` and `iam.roles.get` to work out who has access. The role **Security Reviewer** (`roles/iam.securityReviewer`) includes both. Roles given on a folder or on the whole organisation are not read.

## Files and documents

### SharePoint and OneDrive

`m365-sharepoint`

**Reads** the files in every site, document library and OneDrive, including those of people who have left, and who can open each one.

**Access:** the Microsoft Graph application permissions `Sites.Read.All`, `Files.Read.All`, `User.Read.All`, `GroupMember.Read.All` and `Organization.Read.All`.

**How it reports access**

| In Microsoft 365 | In Riffle |
| --- | --- |
| Anyone links | Public. A link with no expiry date is pointed out, and expired links are ignored. |
| Links for specific people | Each recipient. A guest, or an address outside your own domains, counts as another organisation. |
| Links for the organisation, "Everyone" and "Everyone except external users" | Open to the whole organisation. |
| Entra and Microsoft 365 groups | The group and its members, through nested groups. |
| SharePoint site groups | The group by name. Microsoft Graph does not list who is in it. |

**Where the data is.** Microsoft states a location only for tenants that span several. For any other tenant, look in the Microsoft 365 admin centre under Settings, Org settings, Organisation profile, Data location, and choose the same location on the source.

### Google Drive

`google-drive`

**Reads** the files in shared drives, and in the drive of the account Riffle signs in as. Google documents, spreadsheets and slides are read as text.

**Access:** the scope `https://www.googleapis.com/auth/drive.readonly`. Add the service account as a viewer of each shared drive you want scanned.

**Leaves out** the personal drives of other people.

### Box

`box-enterprise`

**Reads** the files in the folders you name, or in every folder the account can open, with their shared links and collaborators.

**Access:** a token for an app with the scope "Read all files and folders". Add the app's account as a viewer of each folder.

### Dropbox Business

`dropbox-business`

**Reads** files, shared links, and the members of shared folders.

**Access:** the scopes `account_info.read`, `files.metadata.read`, `files.content.read` and `sharing.read`.

### WebDAV or Nextcloud

`webdav-store`

**Reads** files and folders on Nextcloud, ownCloud or any WebDAV server. On Nextcloud and ownCloud it also reads whether an item is shared by a public link or with someone outside.

**Access:** a user who can only view the folders to scan, preferably with an app password. The address must use HTTPS.

### Folder on this server

`local-fs`

**Reads** a folder on the Riffle server, which can be a network share mounted there. Riffle stays inside the folder and does not follow symbolic links.

**Access:** an account that can read the folder. In a container, mount the folder read only.

**Leaves out** hidden files unless you ask for them, and folders named `.git`, `node_modules`, `bin`, `obj`, `dist`, `.venv`, `__pycache__` and `.terraform`. To leave out more, list them on the source, or in a file named `.riffleignore` in the folder.

**Who can reach it.** On Linux and macOS, Riffle points out files that any account on the server can read. It cannot see the permissions of a network share from there. To state them, put a file named `.riffle-access.json` in the folder. [The sample](../fixtures/demo-tenancy/.riffle-access.json) shows the format.

### Confluence Data Center

`confluence-dc`

**Reads** pages, blog posts, comments and attached files in every space, and who can open each space and restricted page.

**Access:** a personal access token for a user who can view the spaces. Confluence says who can open a space only to an administrator of that space.

### Notion

`notion-workspace`

**Reads** the pages and database entries shared with the integration, and whether each is published to the web.

**Access:** an internal integration that can read content and nothing else. Share the pages to scan with it.

**Leaves out** files attached to pages. Notion does not say who a page is shared with, so only the integration's own view and published pages are certain.

## Cloud storage

### Amazon S3

`aws-s3`

**Reads** the objects in every bucket and region, and who can open them through bucket policies, access control lists and IAM. Block Public Access is taken into account, so an old public policy that it cancels out is not reported as public.

**Access:** the [AWS permissions above](#aws), and:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "RiffleListBuckets",
      "Effect": "Allow",
      "Action": ["s3:ListAllMyBuckets", "s3:GetAccountPublicAccessBlock"],
      "Resource": "*"
    },
    {
      "Sid": "RiffleReadBuckets",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketPolicy",
        "s3:GetBucketAcl",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetBucketTagging",
        "s3:GetObject"
      ],
      "Resource": ["arn:aws:s3:::YOUR-BUCKET", "arn:aws:s3:::YOUR-BUCKET/*"]
    }
  ]
}
```

Objects encrypted with a key you manage also need `kms:Decrypt` on that key. To do without `s3:ListAllMyBuckets`, name the buckets on the source.

**Leaves out** the contents of objects in Glacier Flexible Retrieval and Deep Archive, because AWS charges to restore them.

**Other S3 stores.** To scan MinIO, Ceph or another compatible store, enter its address. It must use HTTPS unless it is on the same machine. IAM and account settings do not apply there.

### Azure Blob Storage

`azure-blob`

**Reads** the blobs in every storage account and container of a subscription, and who can open them through public access, roles and account keys.

**Access:** the roles **Reader** on the subscription and **Storage Blob Data Reader** on the storage accounts to scan, with the [Graph permissions above](#microsoft-365-and-azure) for names.

**Leaves out** the contents of blobs in the Archive tier, because Azure charges to bring them back. Access given by shared access signatures, by access control lists on Data Lake accounts, or taken away by deny assignments is not worked out.

### Google Cloud Storage

`gcs-bucket`

**Reads** the files in every bucket of a project, and who can open them through roles on the project, the bucket, a folder or a single file.

**Access:** the [Google permissions above](#google-cloud), and the role **Storage Object Viewer** (`roles/storage.objectViewer`) with `storage.buckets.list`, `storage.buckets.get`, `storage.buckets.getIamPolicy` and `storage.objects.getIamPolicy`.

## Databases and warehouses

**Files in tables.** An application can keep documents in a table, such as scanned forms. For PostgreSQL, MySQL, MariaDB, SQL Server and MongoDB (GridFS), Riffle lists each column of files as an item of its own, and opens up to 40 documents in it, of up to 3 MB each. Pictures are not read.

Riffle asks only questions that read, and takes a sample of each table. Give it an account that cannot write, so that the database enforces this too.

### SQLite file

`sqlite-db`

**Reads** the first rows of each table in one file on the Riffle server. The file is opened so that it cannot be changed.

**Access:** an account that can read the file.

**Leaves out** pictures and other values that are not text.

### PostgreSQL

`postgresql`

**Reads** a sample of the rows of each table and view, in every database that the account can open, and the roles and people who can read them. This works with PostgreSQL 10 and later, Amazon RDS and Aurora, Azure Database for PostgreSQL and Google Cloud SQL. The rows of a large table come from all through it.

**Access:** an account that is not a superuser, made for Riffle. In each database, run:

```sql
CREATE ROLE riffle LOGIN PASSWORD '...';
GRANT pg_read_all_data TO riffle; -- PostgreSQL 14 or later. Otherwise give USAGE on each schema and SELECT on its tables.
```

The address looks like `postgresql://db.example.gov.au:5432/`. Add the name of a database to read only that one. Riffle asks the server to refuse any change it might make. The connection has to be encrypted, with a certificate that Riffle's server trusts for that name. Only a server on the same computer is read without encryption.

Where a row-level policy may hide rows from Riffle's account, the table is listed as read in part.

### MySQL or MariaDB

`mysql`

**Reads** a sample of the rows of each table and view that the account can see, and the accounts and roles that can read them. This also works with Amazon RDS and Aurora, Azure Database for MySQL and Google Cloud SQL. Half of the rows read from a large table are its newest.

**Access:** an account made for Riffle:

```sql
CREATE USER riffle@'%' IDENTIFIED BY '...';
GRANT SELECT, SHOW VIEW ON hr.* TO riffle@'%'; -- For each database to read.
```

MySQL does not say which databases an account cannot see, so list the ones you expect. To find out who else has access, Riffle also needs these. They leave out the column that holds passwords.

```sql
GRANT SELECT (User, Host, Select_priv, account_locked) ON mysql.user TO riffle@'%';
GRANT SELECT ON mysql.db TO riffle@'%';
GRANT SELECT ON mysql.tables_priv TO riffle@'%';
GRANT SELECT ON mysql.role_edges TO riffle@'%';
```

In MariaDB, the column is `is_role` in place of `account_locked`, and the last table is `roles_mapping`.

The address looks like `mysql://db.example.gov.au:3306/`. Add the name of a database to read only that one. The connection has to be encrypted, with a certificate that Riffle's server trusts for that name. Only a server on the same computer is an exception. Riffle asks the server to refuse any change it might make.

### SQL Server

`sql-server`

**Reads** a sample of the rows of each table and view, in every database that the account can open, and the users, groups and roles that can read them. This works with SQL Server 2012 and later, Azure SQL Database and Azure SQL Managed Instance. The rows of a large table come from all through it.

**Access:** a SQL Server login made for Riffle. In each database, run:

```sql
CREATE USER riffle FOR LOGIN riffle;
ALTER ROLE db_datareader ADD MEMBER riffle;
GRANT VIEW DEFINITION TO riffle; -- To see who else has access.
```

The address looks like `sqlserver://sql01.example.gov.au:1433/`. For a named instance, use the port that it listens on. Azure SQL Database needs the name of a database at the end. The connection is always encrypted, with a certificate that Riffle's server trusts for that name. Only a server on the same computer can use the certificate that SQL Server makes for itself. Riffle sends only questions, and takes no locks that would keep others waiting.

**Leaves out** columns that use Always Encrypted. Where a mask or a security policy may keep something from Riffle's account, the table is listed as read in part. Riffle cannot sign in with a Windows or Entra account.

Tested against Azure SQL Edge, which has the engine of SQL Server 2019. `scripts/test-sql-server.sh` repeats the test in a container. It has not been tested against Azure SQL Database.

**Not yet tried** on a real SQL Server. It was built from the published protocol, and tested with an independent program that speaks it.

### MongoDB

`mongodb`

**Reads** a sample of the documents in each collection, and the accounts that can read them. Half of the documents read from a large collection are its newest. Riffle also checks whether the server answers without a sign-in, which is how MongoDB is first installed.

**Access:** an account made for Riffle in the database `admin`, or in the one database that it is to read:

```javascript
db.getSiblingDB("admin").createRole({
  role: "seeUsers", roles: [],
  privileges: [
    { resource: { cluster: true }, actions: ["viewUser"] },
    { resource: { db: "", collection: "" }, actions: ["viewRole"] },
  ],
});
db.getSiblingDB("admin").createUser({
  user: "riffle", pwd: passwordPrompt(),
  roles: ["readAnyDatabase", "seeUsers"], // Or { role: "read", db: "portal" } for each database.
});
```

The address looks like `mongodb://mongo01.example.gov.au:27017/`. Add the name of a database to read only that one. For a replica set or MongoDB Atlas, give the address of one of its servers, and not one that starts with `mongodb+srv`. The connection has to be encrypted, with a certificate that Riffle's server trusts for that name. Only a server on the same computer is read without encryption.

**Leaves out** fields that the application encrypted, and people whose access comes from LDAP. Riffle itself signs in with a user name and password, and not with a certificate, LDAP or AWS.

### PostgREST

`postgrest-api`

**Reads** the first rows of each table and view that PostgREST or Supabase offers, and whether someone without an account can read them too.

**Access:** a token for a role that has only `SELECT`. Without a token, Riffle sees what any visitor sees.

### Snowflake

`snowflake-warehouse`

**Reads** the first rows of each table and view, and the roles and people who can read them.

**Access:** a key pair or OAuth token for a role with `USAGE` on the databases and schemas, `SELECT` on the tables, and `USAGE` on a small warehouse. Do not use `ACCOUNTADMIN`. Reading rows uses the warehouse, which costs money.

### Google BigQuery

`bigquery-warehouse`

**Reads** the first rows of each table, and who can open each dataset. It does not run queries, so there is no charge for data scanned.

**Access:** the [Google permissions above](#google-cloud) and the role **BigQuery Data Viewer** (`roles/bigquery.dataViewer`).

### Databricks

`databricks-ws`

**Reads** notebooks, dashboards, files, and the settings of clusters and jobs, with who can open each one. It lists the tables and volumes in Unity Catalog. It reads rows only if you name a SQL warehouse, because running one costs money.

**Access:** a token for a service principal that can view the workspace folders, with `BROWSE` on the catalogues, and `USE CATALOG`, `USE SCHEMA` and `SELECT` on the tables to read.

**Leaves out** ORC files and secrets.

### Trino or Presto

`trino-lakehouse`

**Reads** the first rows of each table in each catalogue, and who has been given access to them, if the catalogue records that.

**Access:** a user who has only `SELECT`.

### ClickHouse

`clickhouse-db`

**Reads** the first rows of each table. Every request tells ClickHouse to refuse changes.

**Access:** a user who has only `SELECT`. To find out who else has access, the user also needs `SHOW ACCESS`.

### OpenSearch or Elasticsearch

`opensearch-index`

**Reads** a sample of documents from each index, and the roles that can read it.

**Access:** a role with `read`, `view_index_metadata` and `monitor` on the indexes. To find out who has access, it also needs to read the security settings.

**Leaves out** the cluster's own indexes, unless you name one.

### CouchDB

`couchdb-store`

**Reads** a sample of documents from each database, and the members and administrators of each database.

**Access:** a user who is a member of the databases. Only a server administrator can list every database, so otherwise name them.

**Leaves out** files attached to documents.

### Neo4j

`neo4j-graph`

**Reads** a sample of nodes and relationships of each kind, in every database.

**Access:** a user with the `reader` role. To find out who has access, the user also needs `SHOW USER` and `SHOW PRIVILEGE`.

**Leaves out** nodes without a label.

### Cassandra or ScyllaDB

`cassandra-stargate`

**Reads** the first rows of each table, through the Stargate gateway.

**Access:** a token for a role that has only `SELECT`. Stargate does not say who else has access.

### Amazon DynamoDB

`aws-dynamodb`

**Reads** the first items of each table in every region, and who can read the table through IAM and its own policy.

**Access:** the [AWS permissions above](#aws), and `dynamodb:ListTables`, `dynamodb:DescribeTable`, `dynamodb:GetResourcePolicy` and `dynamodb:Scan`. AWS charges a small amount for the items read.

### Google Cloud Firestore

`gcp-firestore`

**Reads** a sample of documents from each collection, who has access, and whether the security rules let anyone read without signing in.

**Access:** the [Google permissions above](#google-cloud) and the role **Cloud Datastore Viewer** (`roles/datastore.viewer`).

**Leaves out** collections inside documents, and databases in Datastore mode.

### Azure Cosmos DB

`azure-cosmosdb`

**Reads** the first items of each container in NoSQL accounts, with who can open them, which networks can connect and which regions hold a copy. It signs in as itself and never asks for an account key.

**Access:** the role **Reader** on the subscription, and Cosmos DB's own role **Cosmos DB Built-in Data Reader** on each account, with the [Graph permissions above](#microsoft-365-and-azure) for names.

**Leaves out** items in MongoDB, Cassandra, Gremlin and Table accounts. Their settings are still read.

### Hasura

`hasura-graphql`

**Reads** the connection details and headers written into its settings, the roles that can read each table, and the first rows of the tables.

**Access:** the admin secret, because Hasura shows its settings to nothing less.

### Metabase

`metabase-bi`

**Reads** saved questions, their SQL, dashboards and notes, with public links and the groups that can open each collection.

**Access:** an API key. Metabase says who has access only to a key in the Administrators group.

**Leaves out** the results of questions.

### Apache Superset

`superset-bi`

**Reads** dashboards, charts, saved queries and the SQL of datasets, and the roles that can open them.

**Access:** a user who can view them all. Superset has no role that sees everything without being able to change it, so create one with the "can read" permissions.

**Leaves out** the results of queries.

## Code and delivery

### Git repository

`git-repo`

**Reads** the current files of one repository on the Riffle server, and every version in the history of every branch. A deleted secret stays in history, and anyone who can clone the repository can read it.

**Access:** an account that can read the folder, which can be a checkout or a bare mirror. If the copy holds only recent commits, Riffle tells you how to get the rest.

**Leaves out** submodules, which you can add as sources of their own, and large files kept in Git LFS.

### GitLab

`gitlab-repo`

**Reads** files on the default branch, issues with their descriptions, and snippets, and who can open each project.

**Access:** a token with the `read_api` scope, for a user with at least the Reporter role in the projects.

**Leaves out** comments, pictures, fonts, compiled files, and folders of other people's code or built files, such as `node_modules`, `vendor` and `dist`, and earlier versions of files. To search history, add a mirror as a Git repository.

### GitHub Enterprise Server

`github-enterprise`

**Reads** files on the default branch and the descriptions of issues, and who can open each repository.

**Access:** a fine-grained token that can read Contents, Issues and Metadata. GitHub lists collaborators only to someone who can push to the repository.

**Leaves out** comments, pictures, fonts, compiled files, and folders of other people's code or built files, such as `node_modules`, `vendor` and `dist`, and earlier versions of files.

### Gitea or Forgejo

`gitea-repo`

**Reads** files on the default branch and the descriptions of issues, and who can open each repository.

**Access:** a token with `read:repository`, `read:issue` and `read:organization`.

**Leaves out** comments, pictures, fonts, compiled files, and folders of other people's code or built files, such as `node_modules`, `vendor` and `dist`, and earlier versions of files.

### Bitbucket Data Center

`bitbucket-dc`

**Reads** files on the default branch and the descriptions of pull requests, and who can open each project and repository.

**Access:** an HTTP access token with Project read. Bitbucket says who has access only to an administrator of the project.

**Leaves out** people's personal repositories, comments, pictures, fonts, compiled files, and folders of other people's code or built files, such as `node_modules`, `vendor` and `dist`, and earlier versions of files.

### Azure DevOps

`azure-devops`

**Reads** files on the default branch, wiki pages, and the members of each project's teams.

**Access:** a personal access token with the scopes Code (Read), Wiki (Read) and Project and Team (Read).

**Leaves out** work items, pipelines, pictures, fonts, compiled files, and folders of other people's code or built files, such as `node_modules`, `vendor` and `dist`, and earlier versions of files.

### Jenkins

`jenkins-ci`

**Reads** the settings of every job, and the log and saved files of every build that Jenkins still keeps.

**Access:** a user with Overall Read, Job Read and Job Extended Read. Without the last, the settings of jobs cannot be read.

Jenkins does not say who can read a job, so Riffle reports only whether someone without an account can.

### Buildkite

`buildkite-ci`

**Reads** the steps and settings of each pipeline, and the teams that can open it.

**Access:** a token with the scopes `read_user`, `read_organizations`, `read_pipelines` and `read_teams`.

**Leaves out** build logs and files.

### Octopus Deploy

`octopus-deploy`

**Reads** the variables and deployment steps of every project and variable set, and who can see them. A value marked sensitive is never sent back by Octopus.

**Access:** an API key for a user with the Project Viewer role in each space. To find out who has access, the user also needs to view users, teams and roles.

**Leaves out** steps kept in Git. Riffle names those projects, so that you can add the repository.

### Argo CD

`argocd-gitops`

**Reads** the settings written into each application, and the roles of each project.

**Access:** a token for an account with the built-in `role:readonly`.

Argo CD does not say who holds the roles that cover every project.

### Terraform

`terraform-cloud`

**Reads** the variables and the current state of every workspace, on HCP Terraform or Terraform Enterprise. State holds every value Terraform set, including passwords. A variable marked sensitive is never sent back.

**Access:** a team token with "Read variables" and "Read state versions" on the workspaces.

### SonarQube

`sonarqube-code`

**Reads** the source files of every project, and who can see the code.

**Access:** a token for a user with Browse and See Source Code. SonarQube says who has access only to an administrator of the project.

### Artifactory or Nexus

`artifact-repo`

**Reads** the text files, settings and archives in each repository that holds its own files, and who can open it.

**Access:** a user who can read the repositories. Both products say who has access only to someone who manages them.

**Leaves out** compiled programs and packages, and container images. Add those as a container registry.

### Container registry

`oci-registry`

**Reads** the settings, labels and build history of each image, on Harbor or any registry that follows the Docker standard. On Harbor it also reads who can open each project.

**Access:** a user or robot account that can pull.

**Leaves out** the files inside images.

## Messages and service desks

### Teams and Exchange

`m365-teams-mail`

**Reads** the messages in Teams channels with their replies, and the messages in mailboxes with their attachments. It uses the protective marking in the message header, and points out messages sent outside the organisation.

**Access:** the Microsoft Graph application permissions `Team.ReadBasic.All`, `Channel.ReadBasic.All`, `ChannelMessage.Read.All`, `ChannelMember.Read.All`, `GroupMember.Read.All`, `User.Read.All`, `Mail.Read` and `Organization.Read.All`. Use an application access policy in Exchange to limit which mailboxes it can open.

**Leaves out** private chats, and older messages in mailboxes that hold more than the limit, which is 500 unless you raise it.

### Slack

`slack-workspace`

**Reads** the messages, replies and files in channels, and who is in each private or shared channel.

**Access:** a token with the scopes `channels:read`, `channels:history`, `groups:read`, `groups:history`, `files:read`, `users:read` and `users:read.email`. Add the app to each private channel to scan.

**Leaves out** direct messages.

### Mattermost

`mattermost-chat`

**Reads** the messages in channels, and who is in each private channel.

**Access:** a token for a user who belongs to the teams. Mattermost lists private channels only to an administrator.

**Leaves out** direct messages, and files attached to messages.

### Jira Data Center

`jira-dc`

**Reads** the descriptions, comments and attached files of issues, and who can open each project.

**Access:** a personal access token for a user with Browse Projects. Jira says who can open a project only to an administrator of it.

Where an issue has a security level, Riffle shows the level's name, because Jira does not say who is in it.

### ServiceNow

`servicenow-itsm`

**Reads** knowledge articles, incidents with their notes, and attached files, or the tables you name.

**Access:** a user with roles that can read those tables. To find out who has access, the user also needs to read `sys_security_acl_role` and `sys_user_has_role`.

### Zendesk

`zendesk-support`

**Reads** tickets with their comments, and help centre articles, with the agents and groups that can open them.

**Access:** an API token for an administrator, because Zendesk exports tickets for nobody else.

**Leaves out** files attached to tickets.

### Redmine

`redmine-itsm`

**Reads** issues with their notes and attached files, wiki pages and project files, and the members of each project.

**Access:** the API key of a user who can view the projects.

## Platforms and configuration

### Kubernetes

`k8s-cluster`

**Reads** ConfigMaps, and the settings and commands written straight into deployments, stateful sets, daemon sets and scheduled jobs, in every namespace. Access comes from the cluster's own roles.

**Access:** a service account with this role:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: riffle-read-only
rules:
  - apiGroups: [""]
    resources: ["namespaces", "configmaps"]
    verbs: ["get", "list"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets"]
    verbs: ["list"]
  - apiGroups: ["batch"]
    resources: ["cronjobs"]
    verbs: ["list"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
    verbs: ["list"]
```

**Leaves out** Secrets, and pods and jobs that were started by hand. Riffle never asks for Secrets, so do not give it access to them.

### Consul key-value store

`consul-kv`

**Reads** every key and its value, and the policies that let someone read them.

**Access:** a token with `key_prefix "" { policy = "read" }`. To find out who has access, it also needs `acl = "read"`.

### etcd

`etcd-kv`

**Reads** every key and its value.

**Access:** a user with a role that can read the keys. etcd says who has access only to its root user.

**Leaves out** the objects of a Kubernetes cluster. Add the cluster as a source instead.

### Nomad

`nomad-jobs`

**Reads** the settings and templates of every job, and the policies that let someone read them.

**Access:** a token whose policy has `namespace "*" { policy = "read" }`. To find out who has access, Nomad needs a management token.

**Leaves out** Nomad variables.

### HashiCorp Vault or OpenBao

`vault-posture`

**Reads** policies, the list of secret engines, and whether an audit log is kept. It never reads a secret.

**Access:** a token with this policy:

```hcl
path "sys/policies/acl" { capabilities = ["list"] }
path "sys/policies/acl/*" { capabilities = ["read"] }
path "sys/mounts" { capabilities = ["read"] }
path "sys/audit" { capabilities = ["read", "sudo"] }
```

Vault does not say who was given each policy.

### Azure App Configuration

`azure-appconfig`

**Reads** every setting in one store. Given the subscription, it also finds out who can read the store and where it is.

**Access:** the role **App Configuration Data Reader** on the store, and **Reader** on the subscription.

**Leaves out** the secrets that settings refer to in Key Vault, and earlier versions of settings.

### AWS Systems Manager parameters

`aws-ssm-params`

**Reads** parameters that are not encrypted, in every region, and who can read them.

**Access:** the [AWS permissions above](#aws), and `ssm:DescribeParameters` and `ssm:GetParameter`.

**Leaves out** the value of encrypted parameters (SecureString). Riffle counts them, and never asks AWS to decrypt one.

### Apache Airflow

`airflow-vars`

**Reads** variables, connections and the source code of workflows, and the roles that can see them. It works with Airflow 2 and 3.

**Access:** a user with the Viewer role, and permission to read variables and connections. Airflow says who has access only to an administrator.

### Kafka Connect

`kafka-connect`

**Reads** the settings of every connector, where passwords are often written in plain text.

**Access:** a user who can sign in, if sign-in is switched on. Kafka Connect does not say who else can.

### Kafka schema registry

`schema-registry`

**Reads** the latest version of each schema, with its descriptions, examples and default values.

**Access:** a user who can read the subjects.

**Leaves out** earlier versions, and the messages themselves.

### RabbitMQ

`rabbitmq-broker`

**Reads** the settings that hold passwords for other servers, such as shovels and federation, and who can read each virtual host. It also tries the account and password that RabbitMQ is installed with.

**Access:** a user with the `policymaker` tag to see the settings, or `administrator` to see who has access as well.

**Leaves out** messages.

### Grafana

`grafana-dashboards`

**Reads** dashboards, snapshots, alert rules, contact points and data sources, and who can open them.

**Access:** a service account with the Viewer role reads dashboards. Data sources, contact points and permissions need the Admin role.

### Grafana Loki

`loki-logs`

**Reads** the newest lines of each log stream from the last 30 days, 1,000 lines unless you change it.

**Access:** whatever the service in front of Loki asks for, and the tenant name if Loki has several.

### Prometheus and Alertmanager

`prometheus-rules`

**Reads** the running configuration, and the alert and recording rules.

**Access:** a user who can sign in, if sign-in is switched on.

### Sentry

`sentry-events`

**Reads** the events of every issue, newest first, and the teams that can open each project. It points out projects that do not hide passwords and other sensitive values.

**Access:** a token with the scopes `org:read`, `project:read`, `team:read`, `member:read` and `event:read`.

## Cloud service settings

These connectors read names, settings, tags and access, and not what the service protects.

### AWS Secrets Manager

`aws-secrets-mgr`

**Reads** the name, description, tags and policy of each secret in every region, who can read it, and whether it is changed automatically. It never asks for a value.

**Access:** the [AWS permissions above](#aws), and `secretsmanager:ListSecrets` and `secretsmanager:GetResourcePolicy`. Do not give it `secretsmanager:GetSecretValue`.

### Amazon RDS and Aurora

`aws-rds-posture`

**Reads** the settings and tags of each database in every region, whether the internet can connect, and whether a snapshot is shared with another account.

**Access:** the [AWS permissions above](#aws), and `rds:DescribeDBInstances`, `rds:DescribeDBSnapshots`, `rds:DescribeDBClusterSnapshots`, `rds:DescribeDBSnapshotAttributes`, `rds:DescribeDBClusterSnapshotAttributes` and `ec2:DescribeSecurityGroups`.

**Leaves out** rows. To read them, add the database itself as a PostgreSQL, MySQL or SQL Server source.

### AWS KMS keys

`aws-kms-posture`

**Reads** the policy and tags of each key you manage, in every region, and whether it is replaced automatically.

**Access:** the [AWS permissions above](#aws), and `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyPolicy`, `kms:GetKeyRotationStatus` and `kms:ListResourceTags`.

### Azure Key Vault

`azure-keyvault-posture`

**Reads** the name, dates and tags of each secret in every vault of a subscription, who can read it, and which networks can connect. It never asks for a value.

**Access:** the role **Reader** on the subscription, with the [Graph permissions above](#microsoft-365-and-azure) for names. It needs no access to the vaults themselves.

Roles that someone can activate for a time, but has not, are not shown.

### Azure SQL

`azure-sql-posture`

**Reads** the settings and tags of each server and database in a subscription, its administrators, and which networks can connect.

**Access:** the role **Reader** on the subscription, with the [Graph permissions above](#microsoft-365-and-azure) for names.

**Leaves out** rows, users who exist only inside a database, and managed instances. To read the rows, add the database itself as a SQL Server source.

### Google Cloud Secret Manager

`gcp-secret-mgr`

**Reads** the name and labels of each secret in a project, where it is kept, and who can read it. It never asks for a value.

**Access:** the [Google permissions above](#google-cloud) and the role **Secret Manager Viewer** (`roles/secretmanager.viewer`).

## Setting names for the API

To add sources through the API, use these names in `settings`. The console's form for each source shows which ones apply.

| Name | Meaning |
| --- | --- |
| `mode` | `live` for a real source, or `fixture` for made-up sample data |
| `region` | Where the source is hosted, or the AWS regions to look in |
| `endpointUrl` | The address of the server |
| `delegatedTokenEnvVar` | The variable that holds a token, or `user:password` |
| `usernameEnvVar`, `clientSecretEnvVar` | The variables that hold a user name, and a password or client secret |
| `authMode` | `SERVICE_PRINCIPAL`, `MANAGED_IDENTITY` or `WORKLOAD_IDENTITY`, for Microsoft sources |
| `tenantId`, `clientId`, `clientCertificatePath` | The app registration, for Microsoft sources |
| `cloud` | `COMMERCIAL`, `GCC_HIGH` or `DOD`, for Microsoft 365 |
| `subscriptionId` | The Azure subscription |
| `roleArn`, `externalId` | The AWS role to use |
| `serviceAccountJsonEnvVar` | The variable that holds a Google service account key |
| `projectId` | The Google Cloud project. Also the organisation, space, schema, database, label or tenant, where a source has one. |
| `includeSites` | Only these sites, projects, channels, folders or similar |
| `bucketAllowlist`, `storageAccountAllowlist`, `tableAllowlist` | Only these buckets, storage accounts or tables |
| `includeOneDrive` | Whether to read OneDrive |
| `rootPath`, `excludeDirs`, `includeHidden`, `maxDepth` | The folder or file to read, and what to leave out |
| `branch`, `maxCommits`, `publicAccess` | The branch, how many commits to search, and whether anyone can clone the repository |
| `maxItemsPerRepository` | The most items to list in each library, bucket or similar |
| `maxSampleRows` | The most rows, documents or messages to read in each |
