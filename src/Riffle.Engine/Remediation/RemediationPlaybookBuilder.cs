using Riffle.Core.Compliance;
using Riffle.Core.Models;

namespace Riffle.Engine.Remediation;

/// <summary>
/// Suggests how to fix a finding. Riffle never runs any of it.
/// <para>
/// People paste these into production, so: show the current state before changing it, put the warning
/// inside the text that gets copied, never replace a whole policy without saying so, and use words
/// where the right command depends on the setup. Check a command against the vendor's current
/// documentation before adding it.
/// </para>
/// </summary>
public static class RemediationPlaybookBuilder
{
    public static RemediationPlaybook Build(FindingRecord finding)
    {
        var facts = ComplianceEvaluator.FactsOf(finding);
        var steps = new StepList();

        // Someone may already hold a credential that was exposed, so changing it comes before closing the door.
        if (facts.Secret)
        {
            steps.Do("Credentials", "Change the exposed credential",
                "1. Create a new credential, and move whatever uses the old one to it.\n" +
                "2. Turn off the old credential.\n" +
                "3. Check the access logs for use you do not recognise, from the day the file was created.\n" +
                "4. Keep the new one in a secrets manager, not in a file.",
                "Removing the file is not enough. Anyone who opened it may have kept the credential.");
        }

        switch (finding.ConnectorType)
        {
            case ConnectorTypes.AwsS3: AmazonS3(finding, facts, steps); break;
            case ConnectorTypes.AzureBlob: AzureBlob(finding, facts, steps); break;
            case ConnectorTypes.GcsBucket: GoogleStorage(finding, facts, steps); break;
            case ConnectorTypes.M365SharePoint: SharePoint(finding, facts, steps); break;
            case ConnectorTypes.LocalFs: LocalFiles(finding, facts, steps); break;
            case ConnectorTypes.SqliteDb: Sqlite(finding, facts, steps); break;
            case ConnectorTypes.GitRepo: Git(finding, facts, steps); break;
            case ConnectorTypes.AwsKmsPosture: AwsKms(facts, steps); break;
            case ConnectorTypes.AwsSecretsMgr: AwsSecrets(facts, steps); break;
            case ConnectorTypes.AwsSsmParams: AwsParameters(facts, steps); break;
            case ConnectorTypes.AwsDynamoDb: AwsDynamoDb(facts, steps); break;
            case ConnectorTypes.AwsRdsPosture: AwsRds(facts, steps); break;
            case ConnectorTypes.AzureKeyVaultPosture: AzureKeyVault(facts, steps); break;
            case ConnectorTypes.AzureSqlPosture: AzureSql(facts, steps); break;
            case ConnectorTypes.AzureCosmosDb: AzureCosmos(facts, steps); break;
            case ConnectorTypes.AzureAppConfig: AzureAppConfig(facts, steps); break;
            case ConnectorTypes.GcpSecretMgr: GoogleSecrets(facts, steps); break;
            case ConnectorTypes.GcpFirestore: Firestore(facts, steps); break;
            case ConnectorTypes.K8sCluster: Kubernetes(facts, steps); break;
        }

        if (PlatformAdvice.For(finding.ConnectorType) is { } advice) Advise(advice, facts, steps);

        if (facts.MarkedAboveLocation || (facts.Marked && (facts.Public || facts.Outsiders)))
        {
            steps.Do("Information security", "Contain the marked document",
                $"1. Limit access to the document, but do not delete it yet.\n" +
                $"2. Tell the document's owner and your security adviser that {finding.PspfLevel ?? "marked"} information was found here.\n" +
                "3. Find out who opened it.\n" +
                "4. Move it to a system authorised for its marking.",
                "Follow your own data spill procedure. Deleting it first can destroy evidence.");
        }

        if (facts.Overseas) Relocate(finding, steps);

        if (facts.StrayCopy)
        {
            steps.Do("Records", "Remove the copy if it is not needed",
                "1. Find the original, and check that it is complete.\n" +
                "2. Check whether a law, a contract or a legal hold requires this copy to be kept.\n" +
                "3. Delete it, along with any older versions the store keeps.");
        }

        if (steps.Items.Count == 0)
        {
            steps.Do("Access", "Check who needs it",
                "1. Compare who can open this item with who needs to.\n2. Remove everyone else.\n3. Apply the right sensitivity label.");
        }

        return new RemediationPlaybook(
            FindingId: finding.Id,
            Title: finding.Title,
            Severity: finding.Severity,
            ConnectorType: finding.ConnectorType,
            CanonicalUri: finding.CanonicalUri,
            ChecklistSteps: finding.RemediationSteps,
            Commands: steps.Items,
            ComplianceControls: finding.ComplianceControls);
    }

    private static void Advise(PlatformAdvice advice, FindingFacts facts, StepList steps)
    {
        if (facts.Public && advice.ClosePublic is not null) steps.Do(advice.Name, "Stop public access", advice.ClosePublic);
        if ((facts.Outsiders || facts.TooManyInsiders || (facts.Public && advice.ClosePublic is null)) && advice.Narrow is not null)
        {
            steps.Do(advice.Name, "Limit it to people who need it", advice.Narrow);
        }

        if (facts.OpenNetwork) steps.Do(advice.Name, "Limit which networks can connect", "Allow only the networks and addresses that need it, or use a private endpoint. Test from one of them before you remove the open rule.");
        if (facts.Unencrypted) steps.Do(advice.Name, "Turn on encryption", "Accept only HTTPS or TLS connections, and turn on encryption for the storage underneath.");
        if (advice.Clean is not null) steps.Do(advice.Name, "Take the data out", advice.Clean);
    }

    // Files and storage

    private static void AmazonS3(FindingRecord finding, FindingFacts facts, StepList steps)
    {
        var bucket = ShellText.Posix(BucketName(finding, "s3://"));
        if (facts.Public || facts.Outsiders || facts.TooManyInsiders)
        {
            steps.Look("AWS CLI", "See who the bucket is open to",
                $"aws s3api get-bucket-policy --bucket {bucket} --query Policy --output text\n" +
                $"aws s3api get-bucket-acl --bucket {bucket}\n" +
                $"aws s3api get-bucket-website --bucket {bucket}",
                "An error that says something does not exist means it is not set.");
        }

        if (facts.Public)
        {
            steps.Change("AWS CLI", "Block public access to the bucket",
                "public websites and downloads from this bucket stop working, and so does access given to other accounts by a public policy",
                $"aws s3api put-public-access-block --bucket {bucket} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                "If the bucket hosts a public website, put it behind CloudFront first.");
        }
        else if (facts.Outsiders || facts.TooManyInsiders)
        {
            steps.Do("Amazon S3", "Limit it to people who need it",
                "Remove the statements that name accounts or groups that do not need the bucket. Saving a bucket policy replaces all of it, so start from the current one.");
        }

        if (facts.Unencrypted)
        {
            steps.Do("Amazon S3", "Check the encryption",
                "Amazon S3 encrypts every new object, but objects stored before January 2023 may not be encrypted until they are copied. For a compatible store, turn on encryption in its own settings.");
        }
    }

    private static void AzureBlob(FindingRecord finding, FindingFacts facts, StepList steps)
    {
        var parts = finding.RepositoryName.Split('/', 2);
        var account = ShellText.Posix(parts[0]);
        var container = ShellText.Posix(parts.Length > 1 ? parts[1] : "<CONTAINER>");
        if (facts.Public)
        {
            steps.Look("Azure CLI", "See which containers are public",
                $"az storage container list --account-name {account} --auth-mode login --query '[?properties.publicAccess].{{name:name,access:properties.publicAccess}}' --output table");
            steps.Change("Azure CLI", "Stop public access to this container",
                "public links to this container stop working",
                $"az storage container set-permission --account-name {account} --name {container} --public-access off",
                "This command signs in with an account key.");
            steps.Change("Azure CLI", "Stop public access to the whole account",
                "public links to every container in the account stop working",
                $"az storage account update --name {account} --allow-blob-public-access false");
        }

        if (facts.Outsiders || facts.TooManyInsiders)
        {
            steps.Do("Azure", "Limit it to people who need it", "Remove role assignments on the container, the account, the resource group and the subscription for people who do not need the data.");
        }

        if (facts.Unencrypted)
        {
            steps.Change("Azure CLI", "Accept only encrypted connections",
                "clients that use plain HTTP or a version of TLS older than 1.2 stop working",
                $"az storage account update --name {account} --https-only true --min-tls-version TLS1_2");
        }
    }

    private static void GoogleStorage(FindingRecord finding, FindingFacts facts, StepList steps)
    {
        var bucket = ShellText.Posix($"gs://{BucketName(finding, "gs://")}");
        if (facts.Public || facts.Outsiders || facts.TooManyInsiders)
        {
            steps.Look("Google Cloud CLI", "See who the bucket is open to", $"gcloud storage buckets get-iam-policy {bucket}\ngcloud storage buckets describe {bucket}");
        }

        if (facts.Public)
        {
            steps.Change("Google Cloud CLI", "Block public access to the bucket",
                "public websites and downloads from this bucket stop working",
                $"gcloud storage buckets update {bucket} --public-access-prevention");
        }

        if (facts.Public || facts.Outsiders || facts.TooManyInsiders)
        {
            steps.Change("Google Cloud CLI", "Remove one person or group",
                "they lose access at once",
                $"gcloud storage buckets remove-iam-policy-binding {bucket} --member='<MEMBER FROM THE POLICY>' --role='<ROLE FROM THE POLICY>'",
                "Run it once for each member and role you want to remove.");
        }
    }

    private static void SharePoint(FindingRecord finding, FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared) return;
        steps.Look("Microsoft Graph PowerShell", "List who the file is shared with",
            "Connect-MgGraph -Scopes 'Files.ReadWrite.All'\n" +
            "Get-MgDriveItemPermission -DriveId '<DRIVE ID>' -DriveItemId '<ITEM ID>' -All | Select-Object Id, Roles, @{n='Scope';e={$_.Link.Scope}}, @{n='Url';e={$_.Link.WebUrl}}, @{n='InheritedFrom';e={$_.InheritedFrom.Path}}",
            $"The file is {ShellText.Printable(finding.AssetPath)} in {ShellText.Printable(finding.RepositoryName)}.",
            RemediationLanguages.PowerShell);
        steps.Change("Microsoft Graph PowerShell", "Remove one link or person",
            "anyone who uses this link loses access",
            "Remove-MgDriveItemPermission -DriveId '<DRIVE ID>' -DriveItemId '<ITEM ID>' -PermissionId '<ID FROM THE LIST>' -Confirm",
            "If InheritedFrom is set, the permission comes from a folder above. Remove it there.",
            RemediationLanguages.PowerShell);
    }

    private static void LocalFiles(FindingRecord finding, FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared) return;
        const string Scheme = "file://";
        var path = ShellText.Posix(finding.CanonicalUri.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase) ? finding.CanonicalUri[Scheme.Length..] : finding.AssetPath);
        steps.Look("Linux or macOS", "See who can open the file", $"ls -l -- {path}");
        if (finding.Exposures.Contains("world-readable"))
        {
            steps.Change("Linux or macOS", "Stop every other account reading the file",
                "programs that run as another account lose access",
                $"chmod o-rwx -- {path}");
        }

        if (facts.Outsiders || finding.Exposures.Contains("overly-broad-group"))
        {
            steps.Do("File server", "Limit it to people who need it", "Replace the group that can open this folder with one that holds only the people who need it. Check the permissions on the share as well as on the folder.");
        }
    }

    private static void Sqlite(FindingRecord finding, FindingFacts facts, StepList steps)
    {
        var table = finding.AssetName;
        steps.Look("SQLite", "Open the right file, and back it up",
            "sqlite3 -readonly '<FULL PATH TO THE DATABASE>' '.tables'\nsqlite3 -readonly '<FULL PATH TO THE DATABASE>' '.backup <BACKUP PATH WITHOUT SPACES>'",
            $"Use the full path to {ShellText.Printable(finding.RepositoryName.Replace("sqlite://", string.Empty, StringComparison.OrdinalIgnoreCase))}. With a wrong path, SQLite makes a new empty database and reports no error.");
        if (finding.Exposures.Contains("world-readable"))
        {
            steps.Change("Linux or macOS", "Limit the file to its owner",
                "programs that run as another account lose access",
                "ls -l '<FULL PATH TO THE DATABASE>'\nchmod 600 '<FULL PATH TO THE DATABASE>'");
        }

        var drop = $"DROP TABLE \"{table.Replace("\"", "\"\"", StringComparison.Ordinal)}\"; VACUUM;";
        steps.Change("SQLite", "Delete the table if it is not needed",
            "this deletes the table for good, so check that the backup opens first",
            $"sqlite3 '<FULL PATH TO THE DATABASE>' {ShellText.Posix(drop)}",
            "Check first whether a law requires you to keep it.");
    }

    private static void Git(FindingRecord finding, FindingFacts facts, StepList steps)
    {
        var path = finding.AssetPath;
        if (path.StartsWith("@commit:", StringComparison.Ordinal) && path.IndexOf('/') is > 0 and var slash) path = path[(slash + 1)..];

        if (finding.ShadowSignals.Contains("git-history-leak"))
        {
            steps.Look("Git", "Make a backup and a copy to work in",
                "git clone --mirror '<REPOSITORY URL>' history-backup.git\ngit clone --mirror '<REPOSITORY URL>' history-rewrite.git",
                "Change any exposed credential first. Then ask everyone to stop pushing.");
            steps.Look("Git", "Rewrite the history in the copy",
                $"cd history-rewrite.git\ngit filter-repo --sensitive-data-removal --invert-paths --path={ShellText.Posix(path)}",
                "This needs git-filter-repo 2.47 or later. Nothing on the server has changed yet.");
            steps.Change("Git", "Replace the history on the server",
                "this overwrites every branch and tag on the server, and everyone must clone again",
                "git push --force --all '<REPOSITORY URL>'\ngit push --force --tags '<REPOSITORY URL>'",
                "Keep history-backup.git. Hosting services can keep old commits in caches and pull requests, so ask them to clear those.");
        }
        else
        {
            steps.Look("Git", "Check that nothing else is staged", "git diff --cached --name-only", "This should print nothing.");
            steps.Change("Git", "Stop tracking the file",
                "Git deletes the file for other people when they pull this commit",
                $"git --literal-pathspecs rm --cached -- {ShellText.Posix(path)}\n" +
                $"printf '%s\\n' {ShellText.Posix(GitIgnoreLine(path))} >> .gitignore\n" +
                "git add .gitignore\ngit commit -m 'Remove sensitive file'",
                "The file stays in the history. If it was ever pushed, change any credential it holds.");
        }

        if (facts.TooWidelyShared) steps.Do("Git hosting", "Limit who can see the repository", "Make the repository private, and remove deploy keys and people who do not need it. Assume that anything in a public repository has been copied.");
    }

    // Cloud services

    private static void AwsKms(FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared) return;
        steps.Look("AWS CLI", "Save the key policy, and a backup",
            "aws kms get-key-policy --region '<REGION>' --key-id '<KEY ID>' --policy-name default --query Policy --output text > key-policy.json\ncp key-policy.json key-policy.backup.json");
        steps.Change("AWS CLI", "Save a narrower key policy",
            "this replaces the whole policy. Keep the statements for the account root, administrators and AWS services, or encrypted data can become unreadable",
            "aws kms put-key-policy --region '<REGION>' --key-id '<KEY ID>' --policy-name default --policy file://key-policy.json",
            "Edit key-policy.json first, and remove only the access you do not want.");
    }

    private static void AwsSecrets(FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared) return;
        steps.Look("AWS CLI", "Save the secret's access policy",
            "aws secretsmanager get-resource-policy --region '<REGION>' --secret-id '<SECRET ID>' --query ResourcePolicy --output text > secret-policy.json");
        steps.Change("AWS CLI", "Save a narrower access policy",
            "this replaces the whole policy, so remove only the statements you do not want",
            "aws secretsmanager put-resource-policy --region '<REGION>' --secret-id '<SECRET ID>' --resource-policy file://secret-policy.json --block-public-policy");
    }

    private static void AwsParameters(FindingFacts facts, StepList steps)
    {
        if (facts.Secret || facts.Unencrypted)
        {
            steps.Look("AWS CLI", "Store the value again, encrypted",
                "read -rs NEW_VALUE\n" +
                "aws ssm put-parameter --region '<REGION>' --name '<NEW NAME>' --type SecureString --value \"$NEW_VALUE\"\n" +
                "unset NEW_VALUE",
                "A plain text parameter cannot be made secure in place, so this needs a new name. Type the changed secret after the first line. It does not show.");
            steps.Change("AWS CLI", "Delete the plain text parameter",
                "anything that still reads the old name stops working, so move it to the new one first",
                "aws ssm delete-parameter --region '<REGION>' --name '<OLD NAME>'");
        }

        if (facts.TooWidelyShared) steps.Do("AWS", "Limit who can read it", "Limit the IAM policies that allow ssm:GetParameter and ssm:GetParametersByPath to the paths each application needs.");
    }

    private static void AwsDynamoDb(FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared) return;
        steps.Look("AWS CLI", "Save the table's access policy",
            "aws dynamodb get-resource-policy --region '<REGION>' --resource-arn '<TABLE ARN>' --query Policy --output text > table-policy.json");
        steps.Do("Amazon DynamoDB", "Remove the access you do not want", "Remove only the statements that give access to everyone or to accounts that do not need the table. Saving a policy replaces all of it, and deleting it also removes the access you want to keep.");
    }

    private static void AwsRds(FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared && !facts.OpenNetwork) return;
        steps.Look("AWS CLI", "Check the database and any waiting changes",
            "aws rds describe-db-instances --region '<REGION>' --db-instance-identifier '<DATABASE>' --query 'DBInstances[0].{Engine:Engine,Public:PubliclyAccessible,Pending:PendingModifiedValues}'");
        steps.Change("AWS CLI", "Take the database off the internet",
            "connections from outside its network stop at once",
            "aws rds modify-db-instance --region '<REGION>' --db-instance-identifier '<DATABASE>' --no-publicly-accessible",
            "Do not add --apply-immediately. It also applies every waiting change, which can cause an outage.");
    }

    private static void AzureKeyVault(FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared && !facts.OpenNetwork) return;
        steps.Look("Azure CLI", "See how the vault is reached",
            "az keyvault show --name '<VAULT>' --resource-group '<GROUP>' --query '{policies:properties.accessPolicies,rbac:properties.enableRbacAuthorization,endpoints:properties.privateEndpointConnections}'");
        steps.Change("Azure CLI", "Allow only private connections",
            "only private endpoints work after this, so test one first",
            "az keyvault update --name '<VAULT>' --resource-group '<GROUP>' --default-action Deny --public-network-access Disabled");
        steps.Do("Azure Key Vault", "Limit who can read secrets", "Remove access policies and role assignments that are not needed. Switching the vault to role-based access turns off every access policy at once, so give each identity a role first.");
    }

    private static void AzureSql(FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared && !facts.OpenNetwork) return;
        steps.Look("Azure CLI", "See who can connect",
            "az sql server firewall-rule list --server '<SERVER>' --resource-group '<GROUP>' --output table\n" +
            "az sql server show --name '<SERVER>' --resource-group '<GROUP>' --query privateEndpointConnections");
        steps.Change("Azure CLI", "Remove a firewall rule that is too wide",
            "clients that connect through this rule lose access",
            "az sql server firewall-rule delete --server '<SERVER>' --resource-group '<GROUP>' --name '<RULE FROM THE LIST>'",
            "Do this before turning off public access, because rules cannot be changed after that.");
        steps.Change("Azure CLI", "Allow only private connections",
            "only private endpoints work after this, so test one first",
            "az sql server update --name '<SERVER>' --resource-group '<GROUP>' --enable-public-network false");
    }

    private static void AzureCosmos(FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared && !facts.OpenNetwork) return;
        steps.Change("Azure CLI", "Allow only private connections",
            "only private endpoints work after this, so test one first",
            "az cosmosdb update --name '<ACCOUNT>' --resource-group '<GROUP>' --public-network-access DISABLED");
        steps.Do("Azure Cosmos DB", "Stop using account keys", "Move applications to Entra ID sign-in, then turn off local authentication. Every key and connection string stops working when you do.");
    }

    private static void AzureAppConfig(FindingFacts facts, StepList steps)
    {
        if (facts.Secret) steps.Do("Azure App Configuration", "Move the secret to Key Vault", "Store the changed secret in Key Vault, and replace the value here with a reference to it. Check every label, because each one holds its own value.");
        if (facts.TooWidelyShared) steps.Do("Azure App Configuration", "Limit who can connect", "Set up a private endpoint and move clients to Entra ID sign-in, then turn off public access and local authentication. Connection strings stop working when you do.");
    }

    private static void GoogleSecrets(FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared) return;
        steps.Look("Google Cloud CLI", "See who can read the secret", "gcloud secrets get-iam-policy '<SECRET>' --project='<PROJECT>'");
        steps.Change("Google Cloud CLI", "Remove one person or group",
            "they lose access at once",
            "gcloud secrets remove-iam-policy-binding '<SECRET>' --project='<PROJECT>' --member='<MEMBER FROM THE POLICY>' --role='<ROLE FROM THE POLICY>'");
    }

    private static void Firestore(FindingFacts facts, StepList steps)
    {
        if (!facts.TooWidelyShared) return;
        steps.Do("Cloud Firestore", "Tighten the security rules",
            "1. Save a copy of the current rules.\n" +
            "2. Write a rule for every collection your apps use, so that each person reaches only their own documents.\n" +
            "3. Test the rules in the emulator.\n" +
            "4. Publish them.",
            "Publishing replaces every current rule, and anything without a rule is refused.");
    }

    private static void Kubernetes(FindingFacts facts, StepList steps)
    {
        if (!facts.Public) return;
        steps.Look("kubectl", "Find bindings that let anyone in",
            "kubectl get clusterrolebindings,rolebindings -A -o json | jq -r '.items[] | select(any(.subjects[]?; .name==\"system:anonymous\" or .name==\"system:unauthenticated\")) | [.kind, (.metadata.namespace // \"-\"), .metadata.name, .roleRef.name] | @tsv'",
            "The system:public-info-viewer binding is there by default, and shows only the version and health of the cluster.");
    }

    /// <summary>Copies first. Deleting the original is a separate decision, made after checking the copy.</summary>
    private static void Relocate(FindingRecord finding, StepList steps)
    {
        steps.Do("Location", "Decide whether it should be in Australia",
            "Holding data overseas is not always wrong. Check your policy, your contracts and, for personal information, whether the provider can use it or only store it.");

        const string After = "This adds a copy and changes nothing else. Check the copy, move whatever uses the data to it, and only then delete the original.";
        switch (finding.ConnectorType)
        {
            case ConnectorTypes.AwsS3:
                steps.Look("AWS CLI", "Copy the bucket to Sydney",
                    $"aws s3 sync {ShellText.Posix($"s3://{BucketName(finding, "s3://")}")} 's3://<BUCKET IN SYDNEY>' --source-region '<REGION NOW>' --region ap-southeast-2", After);
                break;
            case ConnectorTypes.GcsBucket:
                steps.Look("Google Cloud CLI", "Copy the bucket to Sydney",
                    $"gcloud storage rsync -r {ShellText.Posix($"gs://{BucketName(finding, "gs://")}")} 'gs://<BUCKET IN SYDNEY>'", After);
                break;
            case ConnectorTypes.AzureBlob:
                steps.Look("AzCopy", "Copy the container to Australia East",
                    "azcopy copy 'https://<ACCOUNT NOW>.blob.core.windows.net/<CONTAINER>' 'https://<ACCOUNT IN AUSTRALIA>.blob.core.windows.net/<CONTAINER>' --recursive", After);
                break;
            default:
                steps.Do("Location", "Move it, if you decide to",
                    "1. Set up an Australian home for the data, with the same encryption and access or tighter.\n" +
                    "2. Copy the data, and check the copy is complete.\n" +
                    "3. Move whatever uses the data to the new place.\n" +
                    "4. Delete the original and its backups.");
                break;
        }
    }

    /// <summary>One exact path for .gitignore, where *, ? and [ would otherwise match other files.</summary>
    private static string GitIgnoreLine(string path) =>
        "/" + string.Concat(path.Select(static c => c is '*' or '?' or '[' or '\\' or ' ' ? $"\\{c}" : c.ToString()));

    private static string BucketName(FindingRecord finding, string scheme)
    {
        foreach (var candidate in new[] { finding.RepositoryName, finding.CanonicalUri })
        {
            if (candidate.StartsWith(scheme, StringComparison.OrdinalIgnoreCase)) return candidate[scheme.Length..].Split('/')[0];
        }

        return finding.RepositoryName;
    }

    private sealed class StepList
    {
        public List<RemediationCommand> Items { get; } = [];

        /// <summary>Changes nothing that anyone relies on: it reads, copies or adds.</summary>
        public void Look(string platform, string title, string command, string notes = "", string language = RemediationLanguages.Shell) =>
            Items.Add(new RemediationCommand(platform, title, command, notes, language));

        /// <summary>
        /// Changes or removes something. The warning goes into the copied text too, in plain letters
        /// only: a pasted comment is not always treated as one, and must then do no harm.
        /// </summary>
        public void Change(string platform, string title, string warning, string command, string notes = "", string language = RemediationLanguages.Shell) =>
            Items.Add(new RemediationCommand(platform, title, $"# WARNING: {warning}.\n{command}", notes, language, $"{char.ToUpperInvariant(warning[0])}{warning[1..]}."));

        /// <summary>Steps for a person, in words.</summary>
        public void Do(string platform, string title, string text, string notes = "") =>
            Items.Add(new RemediationCommand(platform, title, text, notes, RemediationLanguages.Words));
    }
}
