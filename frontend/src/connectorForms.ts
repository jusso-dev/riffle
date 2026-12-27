import names from "./names.json";
import type { ConnectorType, SourceSettings } from "./types";

export type FormValues = Record<string, string | boolean>;

type FieldKind = "text" | "url" | "variable" | "list" | "number" | "choice" | "flag";

export interface FormField {
  key: keyof SourceSettings;
  label: string;
  kind: FieldKind;
  required?: boolean;
  placeholder?: string;
  hint?: string;
  initial?: string | boolean;
  min?: number;
  max?: number;
  options?: Array<[value: string, label: string]>;
  when?: (values: FormValues) => boolean;
}

export interface ConnectorForm {
  group: string;
  fields: FormField[];
}

type Extra = Partial<FormField>;

const text = (key: keyof SourceSettings, label: string, extra?: Extra): FormField => ({ key, label, kind: "text", ...extra });
const list = (key: keyof SourceSettings, label: string, placeholder: string): FormField => ({
  key,
  label,
  kind: "list",
  placeholder,
  hint: "Optional. Separate entries with commas. Leave empty to include everything.",
});
const address = (placeholder: string, extra?: Extra): FormField => ({
  key: "endpointUrl",
  label: "Address",
  kind: "url",
  required: true,
  placeholder,
  ...extra,
});
const variable = (key: keyof SourceSettings, label: string, initial: string, extra?: Extra): FormField => ({
  key,
  label,
  kind: "variable",
  required: true,
  initial,
  ...extra,
});
const token = (initial: string, extra?: Extra) => variable("delegatedTokenEnvVar", "Access token variable", initial, extra);
const rows = (label = "Rows to read from each table", max = 10_000, initial = "200"): FormField => ({
  key: "maxSampleRows",
  label,
  kind: "number",
  initial,
  min: 1,
  max,
});

const messages: FormField = {
  key: "maxSampleRows",
  label: "Messages to read in each channel",
  kind: "number",
  placeholder: "5000",
  min: 1,
  max: 1_000_000,
  hint: "Newest first. Riffle says so in the results when a channel is only read in part.",
};

/** Shown for sources that cannot report their own location, so nobody assumes they are onshore. */
export const LOCATIONS: Array<[value: string, label: string]> = [
  ["", "Not sure"],
  ...(
    [
      "sovereign-onprem",
      "australia",
      "ap-southeast-2",
      "ap-southeast-4",
      "australiaeast",
      "australiasoutheast",
      "australiacentral",
      "australia-southeast1",
      "australia-southeast2",
      "overseas",
    ] as const
  ).map((region): [string, string] => [region, names.places[region]]),
];

const location: FormField = {
  key: "region",
  label: "Where is it hosted?",
  kind: "choice",
  options: LOCATIONS,
  hint: "This service does not report its location. If you are not sure, reports show it as not confirmed.",
};

/** A folder can be a network share, so even Riffle's own server cannot tell where it really is. */
const serverLocation: FormField = {
  ...location,
  label: "Where is this storage?",
  hint: "Riffle cannot tell where a disk or network share is. If you are not sure, reports show it as not confirmed.",
};

const itemLimit = (what: string, usual = "5000"): FormField => ({
  key: "maxItemsPerRepository",
  label: `Most items to list in each ${what}`,
  kind: "number",
  placeholder: usual,
  min: 1,
  max: 1_000_000,
  hint: "Riffle says so in the results when it stops at this limit.",
});

const awsRole: FormField[] = [
  text("roleArn", "Role to assume", {
    placeholder: "arn:aws:iam::111122223333:role/RiffleReadOnly",
    hint: "Optional. Leave empty to use the identity Riffle runs as.",
  }),
  text("externalId", "External ID", { hint: "Optional. Set it if the role's trust policy asks for one.", when: (v) => Boolean(v.roleArn) }),
];

const awsRegions = text("region", "AWS regions", {
  placeholder: "Every region",
  hint: "Leave empty to look everywhere, which is how data left offshore is found. Separate several with commas.",
});

const appRegistration = (values: FormValues) => values.authMode === "SERVICE_PRINCIPAL";

function entraSignIn(secretVariable: string, extraOption?: [string, string]): FormField[] {
  return [
    {
      key: "authMode",
      label: "How Riffle signs in",
      kind: "choice",
      required: true,
      initial: extraOption?.[0] ?? "SERVICE_PRINCIPAL",
      options: [
        ...(extraOption ? [extraOption] : []),
        ["SERVICE_PRINCIPAL", "App registration"],
        ["MANAGED_IDENTITY", "Managed identity"],
        ["WORKLOAD_IDENTITY", "Workload identity (Kubernetes)"],
      ],
    },
    text("tenantId", "Tenant ID", { required: true, when: appRegistration }),
    text("clientId", "Application (client) ID", { required: true, when: appRegistration }),
    text("clientId", "Client ID", {
      hint: "Optional. Set it for a user-assigned identity.",
      when: (v) => v.authMode === "MANAGED_IDENTITY",
    }),
    text("clientCertificatePath", "Certificate file", {
      placeholder: "/run/secrets/riffle.pem",
      hint: "Recommended. A path on the Riffle server. Leave empty to use a client secret.",
      when: appRegistration,
    }),
    variable("clientSecretEnvVar", "Client secret variable", secretVariable, {
      when: (v) => appRegistration(v) && !v.clientCertificatePath,
    }),
  ];
}

/** Azure services also accept a ready-made token, for environments that broker their own. */
function azureSignIn(tokenVariable: string): FormField[] {
  return [
    ...entraSignIn("RIFFLE_AZURE_CLIENT_SECRET", ["", "Token in a variable"]),
    token(tokenVariable, { when: (v) => !v.authMode }),
  ];
}

const subscription = text("subscriptionId", "Subscription ID", { required: true, placeholder: "00000000-0000-0000-0000-000000000000" });
const googleProject = text("projectId", "Google Cloud project ID", { required: true, placeholder: "my-project" });

/** A token lasts about an hour, so a key or the identity Riffle runs as is better for regular scans. */
const googleSignIn = (tokenVariable: string): FormField[] => [
  variable("serviceAccountJsonEnvVar", "Service account key variable", "", {
    required: false,
    placeholder: "RIFFLE_GCP_SA_JSON",
    hint: "Optional. Leave this and the token empty to use the identity Riffle runs as.",
  }),
  variable("delegatedTokenEnvVar", "Access token variable", "", { required: false, placeholder: tokenVariable, hint: "Optional. A token stops working after about an hour." }),
];

const FILES = "Files and documents";
const STORAGE = "Cloud storage";
const DATA = "Databases and warehouses";
const CODE = "Code and delivery";
const MESSAGES = "Messages and service desks";
const PLATFORM = "Platforms and configuration";
const POSTURE = "Cloud service settings";

export const CONNECTOR_GROUPS = [FILES, STORAGE, DATA, CODE, MESSAGES, PLATFORM, POSTURE];

export const CONNECTOR_FORMS: Record<ConnectorType, ConnectorForm> = {
  "m365-sharepoint": {
    group: FILES,
    fields: [
      ...entraSignIn("RIFFLE_M365_CLIENT_SECRET"),
      list("includeSites", "Sites", "https://contoso.sharepoint.com/sites/Finance"),
      { key: "includeOneDrive", label: "Include people's OneDrive files", kind: "flag", initial: true },
      itemLimit("library"),
    ],
  },
  "google-drive": {
    group: FILES,
    fields: [...googleSignIn("RIFFLE_GDRIVE_TOKEN"), list("includeSites", "Shared drives", "Finance, Grants"), location],
  },
  "box-enterprise": {
    group: FILES,
    fields: [token("RIFFLE_BOX_TOKEN"), list("includeSites", "Folder IDs", "0, 128394812"), location],
  },
  "dropbox-business": {
    group: FILES,
    fields: [token("RIFFLE_DROPBOX_TOKEN"), list("includeSites", "Folders", "/Finance, /Grants"), location],
  },
  "webdav-store": {
    group: FILES,
    fields: [
      address("https://files.example.gov.au/remote.php/dav/files/riffle/"),
      variable("usernameEnvVar", "User name variable", "RIFFLE_WEBDAV_USER", { required: false }),
      variable("clientSecretEnvVar", "Password variable", "RIFFLE_WEBDAV_PASS", { required: false }),
      token("", { required: false, label: "Access token variable (instead of a password)", placeholder: "RIFFLE_WEBDAV_TOKEN" }),
      { key: "maxDepth", label: "How many folders deep to look", kind: "number", placeholder: "32", min: 1, max: 256 },
      location,
    ],
  },
  "local-fs": {
    group: FILES,
    fields: [
      text("rootPath", "Folder", {
        required: true,
        placeholder: "/mnt/shared",
        hint: "Riffle stays inside this folder. In a container, mount it read only.",
      }),
      list("excludeDirs", "Folder names to skip", "archive, tmp"),
      { key: "includeHidden", label: "Include hidden files", kind: "flag" },
      { key: "maxDepth", label: "How many folders deep to look", kind: "number", placeholder: "32", min: 1, max: 256 },
      itemLimit("folder tree"),
      serverLocation,
    ],
  },
  "confluence-dc": {
    group: FILES,
    fields: [address("https://confluence.example.gov.au/"), token("RIFFLE_CONFLUENCE_PAT"), list("includeSites", "Space keys", "HR, FIN"), location],
  },
  "notion-workspace": {
    group: FILES,
    fields: [address("https://api.notion.com/", { initial: "https://api.notion.com/" }), token("RIFFLE_NOTION_TOKEN"), location],
  },

  "aws-s3": {
    group: STORAGE,
    fields: [
      text("region", "AWS region", {
        required: true,
        initial: "ap-southeast-2",
        hint: "Where Riffle signs in. It scans buckets in every region and reports where each one is.",
      }),
      ...awsRole,
      list("bucketAllowlist", "Buckets", "payroll-exports, citizen-intake"),
      address("https://minio.example.gov.au:9000", {
        required: false,
        label: "Address of a compatible store",
        hint: "Optional. Only for MinIO, Ceph and similar.",
      }),
      { key: "forcePathStyle", label: "Use path-style addresses", kind: "flag", initial: true, when: (v) => Boolean(v.endpointUrl) },
      itemLimit("bucket"),
    ],
  },
  "azure-blob": {
    group: STORAGE,
    fields: [
      subscription,
      ...entraSignIn("RIFFLE_AZURE_CLIENT_SECRET"),
      list("storageAccountAllowlist", "Storage accounts", "payrollstore, intakestore"),
      itemLimit("container"),
    ],
  },
  "gcs-bucket": {
    group: STORAGE,
    fields: [
      googleProject,
      ...googleSignIn("RIFFLE_GCS_TOKEN"),
      list("bucketAllowlist", "Buckets", "exports, archive"),
    ],
  },

  "sqlite-db": {
    group: DATA,
    fields: [
      text("rootPath", "Database file", { required: true, placeholder: "/data/app.sqlite" }),
      list("tableAllowlist", "Tables", "staff, payments"),
      rows(),
      serverLocation,
    ],
  },
  "postgrest-api": {
    group: DATA,
    fields: [
      address("https://api.example.gov.au/rest/v1/"),
      text("projectId", "Schema", { initial: "public" }),
      token("RIFFLE_POSTGREST_TOKEN", { required: false }),
      list("tableAllowlist", "Tables", "applications, payments"),
      rows(),
      location,
    ],
  },
  "snowflake-warehouse": {
    group: DATA,
    fields: [
      address("https://account.ap-southeast-2.snowflakecomputing.com/"),
      token("RIFFLE_SNOWFLAKE_TOKEN"),
      list("includeSites", "Databases", "HR, GRANTS"),
      rows(),
      location,
    ],
  },
  "bigquery-warehouse": {
    group: DATA,
    fields: [googleProject, ...googleSignIn("RIFFLE_BIGQUERY_TOKEN"), list("includeSites", "Datasets", "hr, grants")],
  },
  "databricks-ws": {
    group: DATA,
    fields: [
      address("https://adb-0000000000000000.0.azuredatabricks.net/"),
      token("RIFFLE_DATABRICKS_TOKEN"),
      text("projectId", "SQL warehouse ID", { placeholder: "Do not read rows", hint: "Riffle needs a SQL warehouse to read rows from tables. Running one costs money." }),
      rows(),
      list("includeSites", "Workspace folders", "/Shared, /Users"),
      location,
    ],
  },
  "trino-lakehouse": {
    group: DATA,
    fields: [
      address("https://trino.example.gov.au:8443/"),
      variable("usernameEnvVar", "User name variable", "RIFFLE_TRINO_USER", { required: false }),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_TRINO_AUTH", { required: false, hint: "Holds user:password, or a token." }),
      list("includeSites", "Catalogues or schemas", "iceberg, hive"),
      rows(),
      location,
    ],
  },
  postgresql: {
    group: DATA,
    fields: [
      address("postgresql://db.example.gov.au:5432/"),
      variable("usernameEnvVar", "User name variable", "RIFFLE_POSTGRES_USER"),
      variable("delegatedTokenEnvVar", "Password variable", "RIFFLE_POSTGRES_PASSWORD", { required: false }),
      list("includeSites", "Databases", "hr, grants"),
      rows(undefined, undefined, "1000"),
      location,
    ],
  },
  "sql-server": {
    group: DATA,
    fields: [
      address("sqlserver://sql01.example.gov.au:1433/"),
      variable("usernameEnvVar", "User name variable", "RIFFLE_SQLSERVER_USER"),
      variable("delegatedTokenEnvVar", "Password variable", "RIFFLE_SQLSERVER_PASSWORD"),
      list("includeSites", "Databases", "Payroll, Grants"),
      rows(undefined, undefined, "1000"),
      location,
    ],
  },
  mongodb: {
    group: DATA,
    fields: [
      address("mongodb://mongo01.example.gov.au:27017/"),
      variable("usernameEnvVar", "User name variable", "RIFFLE_MONGODB_USER", { required: false }),
      variable("delegatedTokenEnvVar", "Password variable", "RIFFLE_MONGODB_PASSWORD", { required: false }),
      list("includeSites", "Databases", "portal, grants"),
      rows("Documents to read from each collection", undefined, "1000"),
      location,
    ],
  },
  mysql: {
    group: DATA,
    fields: [
      address("mysql://db.example.gov.au:3306/"),
      variable("usernameEnvVar", "User name variable", "RIFFLE_MYSQL_USER"),
      variable("delegatedTokenEnvVar", "Password variable", "RIFFLE_MYSQL_PASSWORD", { required: false }),
      list("includeSites", "Databases", "hr, grants"),
      rows(undefined, undefined, "1000"),
      location,
    ],
  },
  "clickhouse-db": {
    group: DATA,
    fields: [
      address("https://clickhouse.example.gov.au:8443/"),
      variable("usernameEnvVar", "User name variable", "RIFFLE_CLICKHOUSE_USER", { required: false }),
      variable("delegatedTokenEnvVar", "Password variable", "RIFFLE_CLICKHOUSE_KEY", { required: false }),
      list("includeSites", "Databases", "hr, grants"),
      rows(),
      location,
    ],
  },
  "opensearch-index": {
    group: DATA,
    fields: [
      address("https://search.example.gov.au:9200/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_OPENSEARCH_AUTH", { required: false, hint: "Holds user:password, a token, or ApiKey and a key." }),
      list("includeSites", "Indexes", "portal-logs, billing"),
      rows("Documents to read from each index"),
      location,
    ],
  },
  "couchdb-store": {
    group: DATA,
    fields: [
      address("https://couchdb.example.gov.au/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_COUCHDB_AUTH", { required: false, hint: "Holds user:password, or a token." }),
      list("includeSites", "Databases", "grants, claims"),
      rows("Documents to read from each database"),
      location,
    ],
  },
  "neo4j-graph": {
    group: DATA,
    fields: [
      address("https://neo4j.example.gov.au:7473"),
      text("projectId", "Database", { placeholder: "Every database" }),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_NEO4J_AUTH", { hint: "Holds user:password, or a token." }),
      location,
    ],
  },
  "cassandra-stargate": {
    group: DATA,
    fields: [
      address("https://stargate.example.gov.au:8443/"),
      token("RIFFLE_CASSANDRA_TOKEN", { required: false }),
      list("includeSites", "Keyspaces", "grants, payroll"),
      rows(),
      location,
    ],
  },
  "aws-dynamodb": {
    group: DATA,
    fields: [awsRegions, ...awsRole, list("tableAllowlist", "Tables", "applicants, payroll"), rows()],
  },
  "gcp-firestore": {
    group: DATA,
    fields: [googleProject, ...googleSignIn("RIFFLE_GCP_FIRESTORE_TOKEN"), list("tableAllowlist", "Collections", "applicants, profiles")],
  },
  "azure-cosmosdb": {
    group: DATA,
    fields: [subscription, ...azureSignIn("RIFFLE_AZURE_ARM_TOKEN"), rows("Items to read from each container")],
  },
  "hasura-graphql": {
    group: DATA,
    fields: [
      address("https://graphql.example.gov.au/"),
      variable("delegatedTokenEnvVar", "Admin secret variable", "RIFFLE_HASURA_ADMIN_SECRET", { required: false }),
      location,
    ],
  },
  "metabase-bi": {
    group: DATA,
    fields: [address("https://metabase.example.gov.au/"), variable("delegatedTokenEnvVar", "API key variable", "RIFFLE_METABASE_API_KEY", { hint: "Metabase says who has access only to an administrator's key." }), location],
  },
  "superset-bi": {
    group: DATA,
    fields: [address("https://superset.example.gov.au/"), variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_SUPERSET_AUTH", { hint: "Holds user:password, or a token." }), location],
  },

  "git-repo": {
    group: CODE,
    fields: [
      text("rootPath", "Repository folder", { required: true, placeholder: "/srv/git/app.git", hint: "A checkout or a bare mirror." }),
      text("branch", "Branch", { placeholder: "The current branch, and the history of every branch" }),
      { key: "maxCommits", label: "Commits of history to search", kind: "number", placeholder: "All of them", min: 0, max: 10_000_000 },
      { key: "publicAccess", label: "Anyone can clone this repository", kind: "flag" },
    ],
  },
  "gitlab-repo": {
    group: CODE,
    fields: [
      address("https://gitlab.example.gov.au/"),
      token("RIFFLE_GITLAB_PAT"),
      text("branch", "Branch", { placeholder: "The default branch" }),
      list("includeSites", "Projects", "platform/claims-api"),
      location,
    ],
  },
  "github-enterprise": {
    group: CODE,
    fields: [
      address("https://github.example.gov.au/api/v3/"),
      token("RIFFLE_GHES_PAT"),
      text("branch", "Branch", { placeholder: "The default branch" }),
      list("includeSites", "Repositories", "platform/claims-api"),
      location,
    ],
  },
  "gitea-repo": {
    group: CODE,
    fields: [address("https://git.example.gov.au/"), token("RIFFLE_GITEA_TOKEN"), list("includeSites", "Repositories", "platform/claims-api"), location],
  },
  "bitbucket-dc": {
    group: CODE,
    fields: [
      address("https://bitbucket.example.gov.au/"),
      token("RIFFLE_BITBUCKET_PAT"),
      text("branch", "Branch", { placeholder: "refs/heads/main" }),
      list("includeSites", "Project keys", "CORP, SECOPS"),
      location,
    ],
  },
  "azure-devops": {
    group: CODE,
    fields: [
      address("https://dev.azure.com/my-organisation/"),
      token("RIFFLE_AZURE_DEVOPS_PAT"),
      list("includeSites", "Projects", "Portal, Grants"),
      location,
    ],
  },
  "jenkins-ci": {
    group: CODE,
    fields: [
      address("https://jenkins.example.gov.au/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_JENKINS_AUTH", { required: false, hint: "Holds user:token." }),
      list("includeSites", "Jobs", "nightly-deploy, payroll"),
      location,
    ],
  },
  "buildkite-ci": {
    group: CODE,
    fields: [
      address("https://api.buildkite.com/", { initial: "https://api.buildkite.com/" }),
      text("projectId", "Organisation", { required: true, placeholder: "my-organisation" }),
      token("RIFFLE_BUILDKITE_TOKEN"),
      list("includeSites", "Pipelines", "grants-api, payroll"),
      location,
    ],
  },
  "octopus-deploy": {
    group: CODE,
    fields: [
      address("https://octopus.example.gov.au/"),
      variable("delegatedTokenEnvVar", "API key variable", "RIFFLE_OCTOPUS_API_KEY"),
      text("projectId", "Space", { placeholder: "Every space" }),
      location,
    ],
  },
  "argocd-gitops": {
    group: CODE,
    fields: [address("https://argocd.example.gov.au/"), token("RIFFLE_ARGOCD_TOKEN"), list("includeSites", "Projects", "default, platform"), location],
  },
  "terraform-cloud": {
    group: CODE,
    fields: [
      address("https://app.terraform.io/"),
      text("projectId", "Organisation", { required: true, placeholder: "my-organisation" }),
      token("RIFFLE_TFE_TOKEN"),
      location,
    ],
  },
  "sonarqube-code": {
    group: CODE,
    fields: [address("https://sonar.example.gov.au/"), token("RIFFLE_SONAR_TOKEN"), list("includeSites", "Project keys", "grants-portal"), location],
  },
  "artifact-repo": {
    group: CODE,
    fields: [
      {
        key: "branch",
        label: "Product",
        kind: "choice",
        initial: "artifactory",
        options: [
          ["artifactory", "JFrog Artifactory"],
          ["nexus", "Sonatype Nexus 3"],
        ],
      },
      address("https://artifacts.example.gov.au/artifactory/"),
      token("RIFFLE_ARTIFACT_TOKEN"),
      list("includeSites", "Repository keys", "releases, staging"),
      location,
    ],
  },
  "oci-registry": {
    group: CODE,
    fields: [
      address("https://registry.example.gov.au/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_OCI_AUTH", { required: false, hint: "Holds user:password, or a token." }),
      list("includeSites", "Repositories", "platform/payroll"),
      location,
    ],
  },

  "m365-teams-mail": {
    group: MESSAGES,
    fields: [
      ...entraSignIn("RIFFLE_M365_CLIENT_SECRET", ["", "Token in a variable"]),
      token("RIFFLE_M365_GRAPH_TOKEN", { when: (v) => !v.authMode }),
      {
        ...list("includeSites", "Teams or mailboxes", "payroll@example.gov.au, Finance"),
        hint: "Optional. Leave empty for all of both. If you name only mailboxes, Teams is left out, and the reverse.",
      },
      itemLimit("mailbox", "500"),
      {
        key: "cloud",
        label: "Microsoft cloud",
        kind: "choice",
        initial: "COMMERCIAL",
        options: [
          ["COMMERCIAL", "Commercial, including Australia"],
          ["GCC_HIGH", "US Government GCC High"],
          ["DOD", "US Department of Defense"],
        ],
      },
      location,
    ],
  },
  "slack-workspace": {
    group: MESSAGES,
    fields: [token("RIFFLE_SLACK_BOT_TOKEN"), list("includeSites", "Channels", "support, payroll-help"), messages, location],
  },
  "mattermost-chat": {
    group: MESSAGES,
    fields: [
      address("https://chat.example.gov.au/"),
      token("RIFFLE_MATTERMOST_TOKEN"),
      list("includeSites", "Teams or channels", "ops/support, incidents"),
      messages,
      location,
    ],
  },
  "jira-dc": {
    group: MESSAGES,
    fields: [address("https://jira.example.gov.au/"), token("RIFFLE_JIRA_PAT"), list("includeSites", "Project keys", "HELPDESK, FIN"), location],
  },
  "servicenow-itsm": {
    group: MESSAGES,
    fields: [
      address("https://my-instance.service-now.com/"),
      token("RIFFLE_SERVICENOW_TOKEN"),
      list("includeSites", "Tables", "kb_knowledge, incident"),
      location,
    ],
  },
  "zendesk-support": {
    group: MESSAGES,
    fields: [
      address("https://my-organisation.zendesk.com/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_ZENDESK_AUTH", { hint: "Holds email/token:api_token, or a token." }),
      location,
    ],
  },
  "redmine-itsm": {
    group: MESSAGES,
    fields: [
      address("https://redmine.example.gov.au/"),
      variable("delegatedTokenEnvVar", "API key variable", "RIFFLE_REDMINE_API_KEY"),
      list("includeSites", "Projects", "portal, grants"),
      location,
    ],
  },

  "k8s-cluster": {
    group: PLATFORM,
    fields: [address("https://k8s.example.gov.au:6443/"), token("RIFFLE_K8S_TOKEN"), list("includeSites", "Namespaces", "payments, portal"), location],
  },
  "consul-kv": {
    group: PLATFORM,
    fields: [
      address("https://consul.example.gov.au:8501/"),
      token("RIFFLE_CONSUL_TOKEN", { required: false }),
      list("includeSites", "Key prefixes", "services/payroll"),
      location,
    ],
  },
  "etcd-kv": {
    group: PLATFORM,
    fields: [
      address("https://etcd.example.gov.au:2379/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_ETCD_AUTH", { required: false, hint: "Holds user:password. etcd says who has access only to its root user." }),
      list("includeSites", "Key prefixes", "/config/payroll"),
      location,
    ],
  },
  "nomad-jobs": {
    group: PLATFORM,
    fields: [
      address("https://nomad.example.gov.au:4646/"),
      token("RIFFLE_NOMAD_TOKEN", { required: false }),
      list("includeSites", "Namespaces", "default, payments"),
      location,
    ],
  },
  "vault-posture": {
    group: PLATFORM,
    fields: [
      address("https://vault.example.gov.au:8200/"),
      token("RIFFLE_VAULT_TOKEN"),
      text("projectId", "Namespace", { hint: "Optional. Riffle reads policies and mounts, never secret values." }),
      location,
    ],
  },
  "azure-appconfig": {
    group: PLATFORM,
    fields: [
      address("https://my-store.azconfig.io/"),
      ...azureSignIn("RIFFLE_AZURE_APPCONFIG_TOKEN"),
      text("subscriptionId", "Subscription ID", { hint: "Optional. Lets Riffle find out who can read the store and where it is.", placeholder: "00000000-0000-0000-0000-000000000000" }),
      text("projectId", "Label", { placeholder: "Every label" }),
      location,
    ],
  },
  "aws-ssm-params": {
    group: PLATFORM,
    fields: [awsRegions, ...awsRole, list("includeSites", "Path prefixes", "/grants/, /payroll/")],
  },
  "airflow-vars": {
    group: PLATFORM,
    fields: [
      address("https://airflow.example.gov.au:8080/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_AIRFLOW_AUTH", { required: false, hint: "Holds user:password, or a token. Airflow 3 needs a token." }),
      location,
    ],
  },
  "kafka-connect": {
    group: PLATFORM,
    fields: [
      address("https://connect.example.gov.au:8443/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_KAFKA_CONNECT_AUTH", { required: false, hint: "Holds user:password, or a token." }),
      list("includeSites", "Connectors", "grants-source"),
      location,
    ],
  },
  "schema-registry": {
    group: PLATFORM,
    fields: [
      address("https://schemas.example.gov.au:8081/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_SCHEMA_REGISTRY_AUTH", { required: false, hint: "Holds user:password, or a token." }),
      list("includeSites", "Subjects", "claims-value"),
      location,
    ],
  },
  "rabbitmq-broker": {
    group: PLATFORM,
    fields: [
      address("https://rabbitmq.example.gov.au:15671/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_RABBITMQ_AUTH", { hint: "Holds user:password. The user needs the policymaker tag to see settings, and administrator to see who has access." }),
      location,
    ],
  },
  "grafana-dashboards": {
    group: PLATFORM,
    fields: [address("https://grafana.example.gov.au/"), token("RIFFLE_GRAFANA_TOKEN"), list("includeSites", "Folders", "Grants, Payroll"), location],
  },
  "loki-logs": {
    group: PLATFORM,
    fields: [
      address("https://loki.example.gov.au:3100/"),
      token("RIFFLE_LOKI_TOKEN", { required: false }),
      text("projectId", "Tenant (X-Scope-OrgID)", { hint: "Optional." }),
      location,
    ],
  },
  "prometheus-rules": {
    group: PLATFORM,
    fields: [
      address("https://prometheus.example.gov.au/"),
      variable("delegatedTokenEnvVar", "Sign-in variable", "RIFFLE_PROMETHEUS_AUTH", { required: false, hint: "Holds user:password, or a token." }),
      list("includeSites", "Rule groups", "payroll"),
      location,
    ],
  },
  "sentry-events": {
    group: PLATFORM,
    fields: [address("https://sentry.example.gov.au/"), token("RIFFLE_SENTRY_TOKEN"), list("includeSites", "Projects", "grants-portal"), location],
  },

  "aws-secrets-mgr": {
    group: POSTURE,
    fields: [awsRegions, ...awsRole, { ...list("includeSites", "Secrets that start with", "grants/, payroll/"), hint: "Optional. Riffle reads descriptions, tags and policies, never the values." }],
  },
  "aws-rds-posture": { group: POSTURE, fields: [awsRegions, ...awsRole] },
  "aws-kms-posture": {
    group: POSTURE,
    fields: [awsRegions, ...awsRole],
  },
  "azure-keyvault-posture": { group: POSTURE, fields: [subscription, ...azureSignIn("RIFFLE_AZURE_ARM_TOKEN")] },
  "azure-sql-posture": { group: POSTURE, fields: [subscription, ...azureSignIn("RIFFLE_AZURE_ARM_TOKEN")] },
  "gcp-secret-mgr": {
    group: POSTURE,
    fields: [
      googleProject,
      ...googleSignIn("RIFFLE_GCP_SECRET_TOKEN"),
    ],
  },
};

// Every connector stops somewhere, so each source can raise the limit.
for (const form of Object.values(CONNECTOR_FORMS)) {
  if (!form.fields.some((field) => field.key === "maxItemsPerRepository")) form.fields.push(itemLimit("source"));
}

/** The fields that apply to what has been entered so far. */
export function visibleFields(type: ConnectorType, values: FormValues): FormField[] {
  return CONNECTOR_FORMS[type].fields.filter((field) => !field.when || field.when(values));
}

export function initialValues(type: ConnectorType, settings?: SourceSettings): FormValues {
  const values: FormValues = {};
  for (const field of CONNECTOR_FORMS[type].fields) {
    const saved = settings?.[field.key];
    if (settings && (saved != null || field.kind !== "choice")) {
      values[field.key] = Array.isArray(saved) ? saved.join(", ") : typeof saved === "boolean" ? saved : saved == null ? "" : String(saved);
    } else if (values[field.key] === undefined || values[field.key] === "") {
      values[field.key] = field.initial ?? (field.kind === "flag" ? false : "");
    }
  }
  return values;
}

const VARIABLE_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

/** Problems to fix before saving, by setting. */
export function validateSource(type: ConnectorType, values: FormValues): Record<string, string> {
  const problems: Record<string, string> = {};
  for (const field of visibleFields(type, values)) {
    const value = String(values[field.key] ?? "").trim();
    if (field.kind === "flag") continue;
    if (!value) {
      if (field.required && !field.options?.some(([option]) => option === "")) problems[field.key] = `Enter the ${lowerFirst(field.label)}.`;
      continue;
    }
    if (field.kind === "variable" && !VARIABLE_NAME.test(value)) {
      problems[field.key] = "Enter the name of an environment variable, not the secret itself.";
    }
    if (field.kind === "url" && !isHttpAddress(value)) problems[field.key] = "Enter a full address, starting with https://";
    if (field.kind === "number") {
      const number = Number(value);
      if (!Number.isInteger(number) || number < (field.min ?? 0) || number > (field.max ?? Infinity)) {
        problems[field.key] = `Enter a whole number from ${field.min ?? 0} to ${field.max?.toLocaleString("en-AU")}.`;
      }
    }
  }
  return problems;
}

function lowerFirst(label: string): string {
  return /^[A-Z]{2}/.test(label) ? label : label.charAt(0).toLowerCase() + label.slice(1);
}

function isHttpAddress(value: string): boolean {
  try {
    return ["https:", "http:"].includes(new URL(value).protocol);
  } catch {
    return false;
  }
}

/** Turns the form into settings. Anything the form does not cover is kept as it was. */
export function buildSettings(type: ConnectorType, values: FormValues, existing?: SourceSettings): SourceSettings {
  const settings: Record<string, unknown> = { ...existing, mode: "live" };
  for (const field of CONNECTOR_FORMS[type].fields) delete settings[field.key];
  for (const field of visibleFields(type, values)) {
    const value = values[field.key];
    if (field.kind === "flag") {
      settings[field.key] = value === true;
      continue;
    }
    const entered = String(value ?? "").trim();
    if (!entered) continue;
    settings[field.key] =
      field.kind === "number"
        ? Number(entered)
        : field.kind === "list"
          ? entered.split(",").map((part) => part.trim()).filter(Boolean)
          : entered;
  }
  return settings as unknown as SourceSettings;
}
