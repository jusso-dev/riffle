using Riffle.Core.Models;

namespace Riffle.Connectors;

public sealed class ConnectorRegistry
{
    private readonly Dictionary<string, IDataConnector> _connectors;

    public ConnectorRegistry()
    {
        var list = new IDataConnector[]
        {
            new M365SharePointConnector(),
            new AwsS3Connector(),
            new AzureBlobConnector(),
            new LocalFilesystemConnector(),
            new SqliteDatabaseConnector(),
            new GcsStorageConnector(),
            new GitRepositoryConnector(),
            new WebDavStoreConnector(),
            new ConfluenceDcConnector(),
            new GitLabRepoConnector(),
            new BitbucketDcConnector(),
            new JiraDcConnector(),
            new OpenSearchIndexConnector(),
            new GitHubEnterpriseConnector(),
            new MattermostChatConnector(),
            new OciRegistryConnector(),
            new ArtifactRepoConnector(),
            new ConsulKvConnector(),
            new M365TeamsMailConnector(),
            new KubernetesClusterConnector(),
            new ServiceNowItsmConnector(),
            new GiteaRepoConnector(),
            new SchemaRegistryConnector(),
            new SlackWorkspaceConnector(),
            new AzureDevOpsConnector(),
            new AirflowVarsConnector(),
            new GoogleDriveConnector(),
            new DatabricksWorkspaceConnector(),
            new JenkinsCiConnector(),
            new ZendeskSupportConnector(),
            new GrafanaDashboardsConnector(),
            new BoxEnterpriseConnector(),
            new CouchDbStoreConnector(),
            new NomadJobsConnector(),
            new RedmineItsmConnector(),
            new SonarQubeCodeConnector(),
            new PrometheusRulesConnector(),
            new DropboxBusinessConnector(),
            new NotionWorkspaceConnector(),
            new ClickHouseDbConnector(),
            new PostgreSqlConnector(),
            new MySqlDatabaseConnector(),
            new SqlServerConnector(),
            new MongoDbConnector(),
            new VaultPostureConnector(),
            new MetabaseBiConnector(),
            new SupersetBiConnector(),
            new SentryEventsConnector(),
            new EtcdKvConnector(),
            new TrinoLakehouseConnector(),
            new KafkaConnectConnector(),
            new ArgoCdGitOpsConnector(),
            new LokiLogsConnector(),
            new SnowflakeWarehouseConnector(),
            new BigQueryWarehouseConnector(),
            new TerraformCloudConnector(),
            new RabbitMqBrokerConnector(),
            new PostgRestApiConnector(),
            new OctopusDeployConnector(),
            new BuildkiteCiConnector(),
            new HasuraGraphqlConnector(),
            new CassandraStargateConnector(),
            new AwsSsmParamsConnector(),
            new AzureAppConfigConnector(),
            new AwsSecretsManagerConnector(),
            new AzureKeyVaultPostureConnector(),
            new GcpSecretManagerConnector(),
            new Neo4jGraphConnector(),
            new AwsDynamoDbConnector(),
            new AzureCosmosDbConnector(),
            new GcpFirestoreConnector(),
            new AwsRdsPostureConnector(),
            new AzureSqlPostureConnector(),
            new AwsKmsPostureConnector(),
        };

        _connectors = list.ToDictionary(static c => c.ConnectorType, StringComparer.Ordinal);
    }

    /// <summary>Builds a registry from an explicit set of connectors, for embedding and tests.</summary>
    public ConnectorRegistry(IEnumerable<IDataConnector> connectors)
    {
        _connectors = connectors.ToDictionary(static c => c.ConnectorType, StringComparer.Ordinal);
    }

    public IDataConnector Get(string connectorType) =>
        _connectors.TryGetValue(connectorType, out var connector)
            ? connector
            : throw new ArgumentException($"Unsupported connector type: '{connectorType}'.", nameof(connectorType));

    public IReadOnlyCollection<string> SupportedTypes => _connectors.Keys;
}
