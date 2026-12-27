using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// Dedicated adversarial false-positive regression corpus plus cloud-native
/// Kubernetes Secret and Jupyter Notebook (.ipynb) extraction tests.
/// </summary>
public sealed class ClassifierFalsePositiveTests
{
    [Fact]
    public void EnterpriseCorpus_AustralianPhonesPostcodesCodeAndDocsProduceZeroFalsePositives()
    {
        var files = new (string Filename, string Content)[]
        {
            ("contacts.txt", """
                Australian Office Directory
                Sydney Reception: (02) 9876 5432 | Postcode: 2000
                Melbourne Support: 03 9123 4567 | Postcode: 3000
                Canberra Switchboard: +61 2 6200 1234 | Postcode: 2600
                On-Call Mobile: 0412 345 678 / 0491 570 156
                Toll Free Enquiries: 1300 655 010 or 1800 000 123
                """),
            ("TelemetryService.cs", """
                using System;
                namespace Agency.Platform;
                public class TelemetryService
                {
                    private const string SecretHeaderName = "X-App-Token";
                    protected override string ToString() => "550e8400-e29b-41d4-a716-446655440000";
                    public static readonly string CommitSha = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3";
                    public static readonly double Pi = 3.1415926535897932;
                    // AWS docs examples must never trigger alerts
                    public const string DocKey = "AKIAIOSFODNN7EXAMPLE";
                    public const string DocSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
                    public const string DevDb = "postgres://admin:changeme@localhost:5432/local_dev";
                }
                """),
            ("orders.csv", """
                order_id,invoice_number,sku_code,epoch_ms,unit_price,notes
                123456782,865414088,NSW-12345678,1735113600000,199.95,Standard hardware delivery
                518247535,242877910,VIC-987654321,1735200000000,4532.01,Quarterly office stationery
                430123456,431987654,QLD-430999888,1735300000000,149.00,Unrelated nine-digit order codes
                """),
            ("labels.txt", """
                Certification marks for the third model
                003-240219
                Drawing 123-456782, see also 123456-782
                Widths:
                123
                456
                782
                """),
            ("engineering-handbook.md", $$"""
                # Engineering Handbook
                Read the official architecture guide before opening a pull request on protected branches.
                Our director of engineering reviews superannuation benefit guides annually.
                Veteran engineers maintain the cabinet of test devices in Canberra.
                Use stripe test keys such as sk_t{{""}}est_51N9x8Y7z6A5b4C3d2E1f0G9h and pk_l{{""}}ive_51N9x8Y7z6A5b4C3d2E1f0G9h in sandbox configs only.
                """),
            ("configmap.yaml", """
                apiVersion: v1
                kind: ConfigMap
                metadata:
                  name: app-public-settings
                data:
                  region: ap-southeast-2
                  build_id: "123456782"
                  reference_hash: "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
                  tls_public_cert: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUNrVENDQW5tZ0F3SUJBZ0lVClRlc3RDZXJ0Ci0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K
                """),
        };

        foreach (var (filename, content) in files)
        {
            var result = AustralianClassifierEngine.ClassifyText(content, filename);
            Assert.True(
                result.Hits.Count == 0,
                $"Expected zero false positives in '{filename}', but matched: {string.Join(", ", result.Hits.Select(h => $"{h.RuleId}({h.MaskedValue})@{h.SourceSegment}"))}");
        }
    }

    [Fact]
    public void KubernetesSecretYaml_Base64DecodesSecretsPiiAndPemKeysWhileSkippingConfigMaps()
    {
        var dbUrlB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("postgresql://payroll_svc:S3cur3ProdP@ss99!@db.internal:5432/payroll"));
        var tfnB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("123 456 782"));
        var awsKeyB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("AKIA" + "M8N7P6Q5R4S3T2U1"));
        var pemB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----\n"));

        var manifest = $$"""
            apiVersion: v1
            kind: Secret
            metadata:
              name: payroll-prod-secrets
              namespace: finance
            type: Opaque
            data:
              database_url: {{dbUrlB64}}
              employee_tfn: {{tfnB64}}
              aws_access_key_id: {{awsKeyB64}}
              signing_key: {{pemB64}}
            """;

        var result = AustralianClassifierEngine.ClassifyText(manifest, "k8s-payroll-secret.yaml");

        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretPemPrivateKey, result.UniqueRuleIds);

        // Verify zero raw secrets leak into masked values
        foreach (var hit in result.Hits)
        {
            Assert.DoesNotContain("S3cur3ProdP@ss99!", hit.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain("123 456 782", hit.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain("M8N7P6Q5R4S3T2U1", hit.MaskedValue, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void JupyterNotebook_ExtractsCodeCellsAndDataFrameOutputsWhileIgnoringBase64PlotImages()
    {
        var fakeAwsKey = "AKIA" + "Q9W8E7R6T5Y4U3I2";
        var notebookJson = $$"""
            {
              "nbformat": 4,
              "nbformat_minor": 5,
              "metadata": {},
              "cells": [
                {
                  "cell_type": "markdown",
                  "source": [
                    "OFFICIAL: Sensitive\n",
                    "# Shadow Citizen Health & Payroll Exploration\n"
                  ]
                },
                {
                  "cell_type": "code",
                  "source": [
                    "import boto3\n",
                    "AWS_ACCESS_KEY_ID = '{{fakeAwsKey}}'\n"
                  ],
                  "outputs": [
                    {
                      "output_type": "display_data",
                      "data": {
                        "image/png": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
                        "text/plain": [
                          "   name          tfn       medicare\n",
                          "0  Jane  123 456 782  2428 77910 1\n"
                        ]
                      }
                    }
                  ]
                }
              ]
            }
            """;

        var result = AustralianClassifierEngine.ClassifyText(notebookJson, "citizen-analysis.ipynb");

        Assert.Equal("ipynb", result.FormatInspected);
        Assert.Equal(PspfLevels.OfficialSensitive, result.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuMedicare, result.UniqueRuleIds);
        Assert.Contains(result.Hits, h => h.SourceSegment == "ipynb:cell-2:code" && h.RuleId == ClassifierRuleIds.SecretAwsAccessKey);
        Assert.Contains(result.Hits, h => h.SourceSegment == "ipynb:output-2" && h.RuleId == ClassifierRuleIds.AuTfn);
    }

    [Fact]
    public void NdisParticipantGcpServiceAccountTerraformStateAndJsonl_DetectAndMaskAccurately()
    {
        // 1. NDIS Participant Number (9-digit 43x xxx xxx with NDIA/NDIS context)
        var ndisResult = AustralianClassifierEngine.ClassifyText(
            "NDIS Participant Number: 430 829 145\nPlan Manager: Sovereign Care Australia",
            "ndis-intake.txt");
        Assert.Contains(ClassifierRuleIds.AuNdis, ndisResult.UniqueRuleIds);
        Assert.All(ndisResult.Hits, h => Assert.DoesNotContain("430829145", h.MaskedValue, StringComparison.Ordinal));

        // 2. GCP Service Account JSON keyfile
        var gcpSaJson = """
            {
              "type": "service_account",
              "project_id": "au-sovereign-prod",
              "private_key_id": "0123456789abcdef0123456789abcdef01234567",
              "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----\n",
              "client_email": "riffle-deploy@au-sovereign-prod.iam.gserviceaccount.com"
            }
            """;
        var gcpRes = AustralianClassifierEngine.ClassifyText(gcpSaJson, "gcp-sa-key.json");
        Assert.Contains(ClassifierRuleIds.SecretGcpServiceAccount, gcpRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretPemPrivateKey, gcpRes.UniqueRuleIds);
        Assert.Contains(gcpRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretGcpServiceAccount && h.MaskedValue == "[REDACTED GCP SERVICE ACCOUNT KEY]");

        // 3. Terraform .tfstate.backup extraction
        var fakeAwsKey = "AKIA" + "B2C3D4E5F6G7H8J9";
        var tfstate = $$"""
            {
              "version": 4,
              "resources": [
                {
                  "type": "aws_db_instance",
                  "instances": [
                    {
                      "attributes": {
                        "connection_uri": "postgresql://rdsadmin:Pr0dSup3rS3cret!@rds.ap-southeast-2.internal:5432/prod",
                        "backup_access_key": "{{fakeAwsKey}}"
                      }
                    }
                  ]
                }
              ]
            }
            """;
        var tfRes = AustralianClassifierEngine.ClassifyText(tfstate, "terraform.tfstate.backup");
        Assert.Equal("json", tfRes.FormatInspected);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, tfRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, tfRes.UniqueRuleIds);

        // 4. JSONL / NDJSON stream isolates keys per line (no cross-key bleed onto order_id)
        var jsonl = """
            {"order_id":"865414088","tax_file_number":"123 456 782"}
            {"event":"intake","medicare_number":"2428 77910 1","ndis_participant_id":"431 555 219"}
            """;
        var jsonlRes = AustralianClassifierEngine.ClassifyText(jsonl, "audit-export.jsonl");
        Assert.Equal("jsonl", jsonlRes.FormatInspected);
        Assert.Single(jsonlRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(ClassifierRuleIds.AuMedicare, jsonlRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuNdis, jsonlRes.UniqueRuleIds);
    }

    [Fact]
    public void DotNetWebConfigXmlAttributesPuttyPpkAndExpandedSaasTokens_DetectAndMaskCleanly()
    {
        // 1. .NET web.config XML attributes (connectionStrings + appSettings)
        var webConfig = $$"""
            <?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <connectionStrings>
                <add name="HrPayrollSql" connectionString="Server=sql-syd.internal;Database=Payroll;User Id=payroll_svc;Password=S3cur3IisP4ss99!;" providerName="System.Data.SqlClient" />
              </connectionStrings>
              <appSettings>
                <add key="Default_TFN" value="123 456 782" />
                <add key="Order_Number" value="865414088" />
                <add key="HuggingFaceToken" value="hf_a{{""}}BcDeFgHiJkLmNoPqRsTuVwXyZ1234567890" />
                <add key="LinearApiKey" value="lin_{{""}}api_9876543210abcdefABCDEF0123456789abcdef" />
              </appSettings>
            </configuration>
            """;

        var cfgRes = AustralianClassifierEngine.ClassifyText(webConfig, "web.config");
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, cfgRes.UniqueRuleIds);
        Assert.Single(cfgRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // Order_Number must NOT bleed!
        Assert.Equal(2, cfgRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));

        // 2. PuTTY .ppk v3 private key file
        var ppk = """
            PuTTY-User-Key-File-3: ssh-ed25519
            Encryption: none
            Comment: bastion-sydney-admin
            Public-Lines: 2
            AAAAC3NzaC1lZDI1NTE5AAAAIK9b7c8d9e0f1a2b3c4d5e6f7a8b9c0d
            Private-Lines: 1
            AAAAIEp1c3RBVGVzdFN5bnRoZXRpY0tleUJsb2NrMTIzNDU2Nzg5MA==
            Private-MAC: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
            """;

        var ppkRes = AustralianClassifierEngine.ClassifyText(ppk, "bastion-admin.ppk");
        var hit = Assert.Single(ppkRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretPemPrivateKey);
        Assert.Equal("[REDACTED PRIVATE KEY]", hit.MaskedValue);
    }

    [Fact]
    public void PascalCaseAndSnakeCaseContextBoundaries_DetectTruePositivesAndSuppressFalsePositives()
    {
        var xml = """
            <configuration>
              <appSettings>
                <add key="DefaultEmployeeTfn" value="123 456 782" />
                <add key="OrderId" value="865 414 088" />
                <add key="NdisParticipantId" value="430 829 145" />
                <add key="myGovReference" value="412 839 201A" />
              </appSettings>
            </configuration>
            """;

        var res = AustralianClassifierEngine.ClassifyText(xml, "app.config");
        Assert.Single(res.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // OrderId must be suppressed even with 3-3-3 spacing!
        Assert.Contains(ClassifierRuleIds.AuNdis, res.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuCrn, res.UniqueRuleIds);

        // Plain-text snake_case negative suppression (order_id with 3-3-3 spacing must not trigger AU-TFN)
        var logLine = "event=checkout order_id=865 414 088 invoice_ref=123 456 782\n";
        var logRes = AustralianClassifierEngine.ClassifyText(logLine, "checkout.log");
        Assert.DoesNotContain(ClassifierRuleIds.AuTfn, logRes.UniqueRuleIds);
    }

    [Fact]
    public void PropertiesTfvarsFoldedEmlHeadersAndCloudflareTwilioSquareTokens_ExtractAndMaskCleanly()
    {
        // 1. Java / Spring Boot application.properties with JDBC connection string + TFN + non-sensitive order ID
        var props = """
            ! Spring Boot sovereign service config
            # Comment line with dummy 123 456 782 must be skipped
            spring.datasource.url=jdbc:sqlserver://sql-canberra.internal:1433;databaseName=grants;user=svc_grants;password=S3cur3JdbcP4ss99!;
            citizen.tax_file_number=123 456 782
            commerce.order.id=865 414 088
            """;
        var propRes = AustralianClassifierEngine.ClassifyText(props, "application.properties");
        Assert.Equal("properties", propRes.FormatInspected);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, propRes.UniqueRuleIds);
        Assert.Single(propRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // Comment & order.id must not fire!

        // 2. Terraform .tfvars with Cloudflare API token, Twilio API key, and Square OAuth token
        var tfvars = $$"""
            // Terraform production variables
            cloudflare_api_token = "aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3cF6hJ9k"
            twilio_api_key = "SK01{{""}}23456789abcdef0123456789abcdef"
            square_token = "sq0a{{""}}tp-AbCdEfGhIjKlMnOpQrStUv"
            random_hex_hash = "SK01{{""}}23456789abcdef0123456789abcdef"
            """;
        var tfRes = AustralianClassifierEngine.ClassifyText(tfvars, "prod.tfvars");
        Assert.Equal("tfvars", tfRes.FormatInspected);
        // Must detect Cloudflare + Twilio (with twilio context) + Square = 3 tokens, NOT random_hex_hash!
        Assert.Equal(3, tfRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));

        // 3. RFC 5322 multi-line folded X-Protective-Marking email header
        var foldedEml =
            "From: policy@agency.gov.au\r\n" +
            "To: cabinet-sec@agency.gov.au\r\n" +
            "Subject: Sovereign Architecture Brief\r\n" +
            "X-Protective-Marking: VER=2018.4, NS=gov.au,\r\n" +
            " SEC=PROTECTED,\r\n" +
            "\tCAVEAT=SH:CABINET\r\n" +
            "\r\n" +
            "Please review the attached sovereign briefing note.\r\n";

        var emlRes = AustralianClassifierEngine.ClassifyText(foldedEml, "briefing.eml");
        Assert.Equal("eml", emlRes.FormatInspected);
        Assert.Equal(PspfLevels.Protected, emlRes.Pspf.HighestLevel);
        Assert.Contains(emlRes.Pspf.Caveats, c => c.Contains("CABINET", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void DevOpsCredentialFilesAndBinaryKeystores_DetectAndMaskWithZeroFalsePositives()
    {
        // 1. Docker config.json with base64 user:password registry credential
        var dockerAuthB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("deploy_bot:S3cur3D0ckerP4ss99!"));
        var dockerJson = $$"""
            {
              "auths": {
                "registry.sovereign-agency.gov.au": {
                  "auth": "{{dockerAuthB64}}"
                }
              }
            }
            """;
        var dockerRes = AustralianClassifierEngine.ClassifyText(dockerJson, "config.json");
        var dockerHit = Assert.Single(dockerRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken);
        Assert.Equal("[REDACTED DOCKER REGISTRY CREDENTIAL]", dockerHit.MaskedValue);

        // 2. .npmrc with real token vs env-var substitution (env var must NOT trigger!)
        var npmrc = """
            //npm.pkg.github.com/:_authToken=aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA
            //registry.npmjs.org/:_authToken=${NPM_TOKEN}
            """;
        var npmRes = AustralianClassifierEngine.ClassifyText(npmrc, ".npmrc");
        Assert.Single(npmRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken);

        // 3. .netrc plaintext password + .git-credentials URL (and benign example.com URL must NOT trigger!)
        var netrc = "machine git.sovereign.internal\n  login svc_ci\n  password S3cur3N3trcP4ss99!\n";
        var netrcRes = AustralianClassifierEngine.ClassifyText(netrc, ".netrc");
        Assert.Contains(netrcRes.Hits, h => h.MaskedValue == "[REDACTED NETRC CREDENTIAL]");

        var gitCreds = """
            https://svc_deploy:S3cur3G1tT0k3n99!@git.sovereign.gov.au
            https://alice:S3cur3ExampleP4ss99!@example.com
            """;
        var gitCredRes = AustralianClassifierEngine.ClassifyText(gitCreds, ".git-credentials");
        Assert.Single(gitCredRes.Hits, h => h.MaskedValue == "[REDACTED CREDENTIAL URL]");

        // 4. Binary keystore magic bytes: KeePass .kdbx, Java KeyStore .jks, and PKCS#12 .pfx
        var kdbxBytes = new byte[] { 0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00 };
        var kdbxRes = AustralianClassifierEngine.ClassifyBuffer(kdbxBytes, "agency-secrets.kdbx");
        Assert.Equal("binary-keystore:keepass-kdbx", kdbxRes.FormatInspected);
        Assert.Contains(kdbxRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretPemPrivateKey && h.MaskedValue == "[REDACTED BINARY KEYSTORE (KEEPASS-KDBX)]");

        var jksBytes = new byte[] { 0xFE, 0xED, 0xFE, 0xED, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00 };
        var jksRes = AustralianClassifierEngine.ClassifyBuffer(jksBytes, "prod-keystore.jks");
        Assert.Contains(jksRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretPemPrivateKey && h.MaskedValue == "[REDACTED BINARY KEYSTORE (JAVA-JKS)]");

        var pfxBytes = new byte[48];
        pfxBytes[0] = 0x30;
        pfxBytes[1] = 0x82;
        var pfxRes = AustralianClassifierEngine.ClassifyBuffer(pfxBytes, "signing-cert.pfx");
        Assert.Contains(pfxRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretPemPrivateKey && h.MaskedValue == "[REDACTED BINARY KEYSTORE (PKCS12-PFX)]");

        // Benign PNG must still be skipped with 0 hits
        var pngBytes = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00 };
        var pngRes = AustralianClassifierEngine.ClassifyBuffer(pngBytes, "logo.png");
        Assert.Empty(pngRes.Hits);
    }

    [Fact]
    public void MarkdownPipeTableCellIsolationAndAtlassianTerraformAwsSessionTokens_WorkWithZeroBleed()
    {
        // 1. GFM Markdown table: Order ID column holds valid TFN-checksum 865 414 088 (MUST NOT fire),
        // while Employee TFN column holds 123 456 782 (MUST fire) and surrounding prose carries PSPF banner.
        var markdown = $$"""
            OFFICIAL: Sensitive

            # Sovereign Agency Reconciliation Table

            | Order ID | Employee TFN | Medicare Number |
            | --- | --- | --- |
            | 865 414 088 | 123 456 782 | 2428 77910 1 |

            Atlassian token: ATAT{{""}}T3xFfGF0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghij
            Terraform Cloud: AbCd{{""}}EfGhIjKlMn.atlasv1.1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2V3w4X5y6Z7a8B9c0D1e2F
            aws_session_token=FwoGZXIvYXdzEBYaDK9mP3qR7sT2vW5xY8zA1bC4dE6fG9hJ2kL5mN8pQ1rS4tU7vW0xY3zA6bC9dE2fG5hJ8kL
            """;

        var res = AustralianClassifierEngine.ClassifyText(markdown, "reconciliation.md");
        Assert.Equal("markdown", res.FormatInspected);
        Assert.Equal(PspfLevels.OfficialSensitive, res.Pspf.HighestLevel);

        // Exactly ONE AU-TFN hit (Order ID 865 414 088 was isolated and suppressed!)
        var tfnHit = Assert.Single(res.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Equal("csv:rows", tfnHit.SourceSegment);
        Assert.Contains(ClassifierRuleIds.AuMedicare, res.UniqueRuleIds);
        Assert.Equal(2, res.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.Contains(res.Hits, h => h.RuleId == ClassifierRuleIds.SecretAwsSecretKey && h.MaskedValue == "[REDACTED AWS SESSION TOKEN]");
    }

    [Fact]
    public void HtmlTableCellIsolation_CalendarVCardAndOpenVpnVsPublicKeys_WorkAccurately()
    {
        // 1. HTML Table isolation (e.g. Confluence DC page): Order ID has valid TFN checksum 865 414 088 (MUST NOT fire),
        // while Employee TFN has 123 456 782 (MUST fire) and surrounding banner carries OFFICIAL: Sensitive.
        var html = """
            <html><body>
            <p>OFFICIAL: Sensitive</p>
            <table>
              <tr><th>Order ID</th><th>Employee TFN</th><th>Medicare Number</th></tr>
              <tr><td>865 414 088</td><td>123 456 782</td><td>2428 77910 1</td></tr>
            </table>
            </body></html>
            """;
        var htmlRes = AustralianClassifierEngine.ClassifyText(html, "confluence-payroll.html");
        Assert.Equal("html", htmlRes.FormatInspected);
        Assert.Equal(PspfLevels.OfficialSensitive, htmlRes.Pspf.HighestLevel);
        var htmlTfn = Assert.Single(htmlRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Equal("csv:rows", htmlTfn.SourceSegment);
        Assert.Contains(ClassifierRuleIds.AuMedicare, htmlRes.UniqueRuleIds);

        // 2. iCalendar (.ics) with RFC 5545 folded DESCRIPTION & noisy numeric UID (UID must NOT trigger!)
        var ics =
            "BEGIN:VCALENDAR\r\n" +
            "VERSION:2.0\r\n" +
            "UID:865414088@calendar.agency.gov.au\r\n" +
            "DTSTAMP:20261225T090000Z\r\n" +
            "SUMMARY:Payroll Escalation Handover\r\n" +
            "DESCRIPTION:Follow up employee TFN 123 45\r\n 6 782 and Medicare 2428 77910 1\\nDial-in API key: ghp_1234567890abcdef1234567890abcdef1234\r\n" +
            "END:VCALENDAR\r\n";
        var icsRes = AustralianClassifierEngine.ClassifyText(ics, "handover.ics");
        Assert.Equal("ics", icsRes.FormatInspected);
        Assert.Single(icsRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // Only folded DESCRIPTION TFN, not UID!
        Assert.Contains(ClassifierRuleIds.AuMedicare, icsRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretGithubToken, icsRes.UniqueRuleIds);

        // 3. vCard (.vcf) with contact NOTE containing Medicare & TFN
        var vcf =
            "BEGIN:VCARD\r\n" +
            "VERSION:3.0\r\n" +
            "FN:Jordan Taylor\r\n" +
            "NOTE:Client NDIS participant 430 829 145\r\n" +
            "END:VCARD\r\n";
        var vcfRes = AustralianClassifierEngine.ClassifyText(vcf, "client-contact.vcf");
        Assert.Equal("vcf", vcfRes.FormatInspected);
        Assert.Contains(ClassifierRuleIds.AuNdis, vcfRes.UniqueRuleIds);

        // 4. OpenVPN (.ovpn) static key & Apple .p8 private key MUST trigger
        var ovpn =
            "client\nremote vpn.sovereign.gov.au 1194\n<tls-auth>\n" +
            "-----BEGIN OpenVPN Static key V1-----\n" +
            "0123456789abcdef0123456789abcdef\n" +
            "fedcba9876543210fedcba9876543210\n" +
            "00112233445566778899aabbccddeeff\n" +
            "-----END OpenVPN Static key V1-----\n</tls-auth>\n";
        var ovpnRes = AustralianClassifierEngine.ClassifyText(ovpn, "agency-vpn.ovpn");
        Assert.Contains(ovpnRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretPemPrivateKey && h.MaskedValue == "[REDACTED OPENVPN STATIC KEY]");

        // 5. Public keys & X.509 certificates MUST NOT produce any false positives!
        var publicKeys = """
            -----BEGIN CERTIFICATE-----
            MIIDXTCCAkWgAwIBAgIJAKoK/heBjcOuMA0GCSqGSIb3DQEBBQUAMEUxCzAJBgNV
            BAYTAlVTMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBX
            -----END CERTIFICATE-----
            -----BEGIN PUBLIC KEY-----
            MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7V5k9p2q3r4s5t6u7v8w
            -----END PUBLIC KEY-----
            ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@agency.gov.au
            """;
        var pubRes = AustralianClassifierEngine.ClassifyText(publicKeys, "authorized_keys.pub");
        Assert.Empty(pubRes.Hits);
    }

    [Fact]
    public void WireGuardPrivateVsPublicKeys_DotEnvVariantsAndVaultSupabaseStripeGrafana_WorkCleanly()
    {
        // 1. WireGuard wg0.conf: PrivateKey & PresharedKey MUST fire (exact 32-byte Base64); PublicKey MUST NOT fire!
        var wgConf = """
            # OFFICIAL: Sensitive - Agency Sovereign WireGuard Tunnel
            [Interface]
            Address = 10.200.0.1/24
            PrivateKey = cF9rZXlfMDFfMjM0NTY3ODlhYmNkZWZnaGlqa2xtbm8=

            [Peer]
            PublicKey = cHVibGljX2tleV8xMjM0NTY3ODlhYmNkZWZnaGlqa2w=
            PresharedKey = cHNrX3NlY3JldF85ODc2NTQzMjEwemV4Y3Zibm1hc2Q=
            AllowedIPs = 10.200.0.2/32
            """;
        var wgRes = AustralianClassifierEngine.ClassifyText(wgConf, "wg0.conf");
        Assert.Equal("conf", wgRes.FormatInspected);
        Assert.Equal(PspfLevels.OfficialSensitive, wgRes.Pspf.HighestLevel);
        var wgHits = wgRes.Hits.Where(h => h.RuleId == ClassifierRuleIds.SecretPemPrivateKey).ToList();
        Assert.Equal(2, wgHits.Count);
        Assert.All(wgHits, h => Assert.Equal("[REDACTED WIREGUARD KEY]", h.MaskedValue));

        // Peer-only config with ONLY PublicKey must yield 0 hits!
        var wgPubOnly = "[Peer]\nPublicKey = cHVibGljX2tleV8xMjM0NTY3ODlhYmNkZWZnaGlqa2w=\nEndpoint = vpn.agency.gov.au:51820\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(wgPubOnly, "peer-public.conf").Hits);

        // 2. .env.production variant MUST use row-isolated KV extraction (suppressing adjacent ORDER_ID, detecting PSPF comment header, and catching Vault/Supabase/Stripe/Grafana tokens)
        var envProd = $$"""
            # PROTECTED // PERSONAL PRIVACY
            ORDER_ID=865 414 088
            EMPLOYEE_TFN=123 456 782
            VAULT_BATCH_TOKEN=hvb.{{""}}AAAAAQJ3aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789
            SUPABASE_PAT=sbp_{{""}}0123456789abcdef0123456789abcdef01234567
            STRIPE_WEBHOOK_SECRET=whsec_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8
            GRAFANA_SA_TOKEN=glsa{{""}}_aBcDeFgHiJkLmNoPqRsTuVwXyZ123456_a1b2c3d4
            """;
        var envRes = AustralianClassifierEngine.ClassifyText(envProd, ".env.production");
        Assert.Equal("env", envRes.FormatInspected);
        Assert.Equal(PspfLevels.Protected, envRes.Pspf.HighestLevel);
        Assert.Single(envRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated & suppressed!
        Assert.Equal(4, envRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
    }

    [Fact]
    public void HttpBasicAuthHar_MavenPypirc_BicepParamAndPsvIsolation_WorkAccurately()
    {
        // 1. HTTP Authorization: Basic header in HAR capture + curl log (real Base64 user:pass vs placeholder)
        // ZGVwbG95X2JvdDpTM2N1cjNIYXJQNHNzOTkh == "deploy_bot:S3cur3HarP4ss99!"
        // YWRtaW46Y2hhbmdlbWU= == "admin:changeme" (placeholder -> MUST be ignored!)
        var harLog = """
            GET /api/v1/export HTTP/1.1
            Host: portal.agency.gov.au
            Authorization: Basic ZGVwbG95X2JvdDpTM2N1cjNIYXJQNHNzOTkh
            Authorization: Basic YWRtaW46Y2hhbmdlbWU=
            """;
        var harRes = AustralianClassifierEngine.ClassifyText(harLog, "trace.log");
        var basicHit = Assert.Single(harRes.Hits, h => h.MaskedValue == "[REDACTED HTTP BASIC CREDENTIAL]");
        Assert.Equal(ClassifierRuleIds.SecretSaasApiToken, basicHit.RuleId);

        // 2. Maven settings.xml <server><password> (real vs ${env.NEXUS_PASS} env var)
        var mavenXml = """
            <settings>
              <servers>
                <server>
                  <id>sovereign-nexus</id>
                  <username>svc_maven</username>
                  <password>S3cur3M4v3nP4ss99!</password>
                </server>
                <server>
                  <id>safe-env</id>
                  <username>svc_env</username>
                  <password>${env.NEXUS_PASS}</password>
                </server>
              </servers>
            </settings>
            """;
        var mavenRes = AustralianClassifierEngine.ClassifyText(mavenXml, "settings.xml");
        Assert.Single(mavenRes.Hits, h => h.MaskedValue == "[REDACTED MAVEN CREDENTIAL]");

        // 3. .pypirc plaintext password
        var pypirc = "[pypi]\nusername = svc_pkg\npassword = S3cur3PyP1P4ssword99!\n";
        var pypiRes = AustralianClassifierEngine.ClassifyText(pypirc, ".pypirc");
        Assert.Single(pypiRes.Hits, h => h.MaskedValue == "[REDACTED PYPIRC CREDENTIAL]");

        // 4. Azure .bicepparam row isolation (param orderId ignored, param employeeTfn caught + PSPF // comment)
        var bicepParam = """
            // OFFICIAL: Sensitive
            using './main.bicep'
            param orderId = '865 414 088'
            param employeeTfn = '123 456 782'
            """;
        var bicepRes = AustralianClassifierEngine.ClassifyText(bicepParam, "prod.bicepparam");
        Assert.Equal("bicepparam", bicepRes.FormatInspected);
        Assert.Equal(PspfLevels.OfficialSensitive, bicepRes.Pspf.HighestLevel);
        Assert.Single(bicepRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);

        // 5. Pipe-separated values (.psv) Australian banking/ATO export isolation
        var psv = "Order ID|Employee TFN|Medicare Number\n865 414 088|123 456 782|2428 77910 1\n";
        var psvRes = AustralianClassifierEngine.ClassifyText(psv, "ato-batch.psv");
        Assert.Single(psvRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(ClassifierRuleIds.AuMedicare, psvRes.UniqueRuleIds);
    }

    [Fact]
    public void AgeKeys_AwsPresignedUrls_AzureServiceBusCosmosAndAuPhoneGuards_WorkAccurately()
    {
        // 1. age / SOPS private key fires; public age1... key & repeated-char dummy private key MUST yield 0 hits
        var ageKeyFile = $$"""
            # created: 2026-12-25T10:00:00+11:00
            # public key: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
            AGE-{{""}}SECRET-KEY-1QYQSZ8G9X2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE6
            """;
        var ageRes = AustralianClassifierEngine.ClassifyText(ageKeyFile, "keys.txt");
        var ageHit = Assert.Single(ageRes.Hits, h => h.MaskedValue == "[REDACTED AGE PRIVATE KEY]");
        Assert.Equal(ClassifierRuleIds.SecretPemPrivateKey, ageHit.RuleId);

        var agePublicOnly = $$"""
            recipients:
              - age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
            dummy: AGE-{{""}}SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ
            """;
        Assert.Empty(AustralianClassifierEngine.ClassifyText(agePublicOnly, ".sops.yaml").Hits);

        // 2. AWS Presigned S3 URL (any query param order) fires alongside embedded access key; unsigned S3 URL yields 0 hits
        var presignedLog = """
            Download link: https://agency-payroll-au.s3.ap-southeast-2.amazonaws.com/export.csv?X-Amz-Signature=9f3c7e1a5b2d8046e1c9a3f7d5b208469f3c7e1a5b2d8046e1c9a3f7d5b20846&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA3X9Q7M2N4P8R6T1W%2F20261225%2Fap-southeast-2%2Fs3%2Faws4_request&X-Amz-Expires=3600
            Public unsigned URL: https://agency-docs.s3.ap-southeast-2.amazonaws.com/handbook.pdf
            """;
        var presignedRes = AustralianClassifierEngine.ClassifyText(presignedLog, "download-audit.log");
        Assert.Single(presignedRes.Hits, h => h.MaskedValue == "[REDACTED AWS PRESIGNED URL]");
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, presignedRes.UniqueRuleIds);

        var unsignedOnly = "https://agency-docs.s3.ap-southeast-2.amazonaws.com/handbook.pdf?versionId=null";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(unsignedOnly, "links.txt").Hits);

        // 3. Azure Service Bus & Cosmos DB connection strings (real vs placeholder)
        var azureBusAndCosmos = $$"""
            SERVICE_BUS_CONN=Endpoint=sb://agency-claims-au.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;Shar{{""}}edAccessKey=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2mN5=
            COSMOS_DB_CONN=AccountEndpoint=https://agency-grants-au.documents.azure.com:443/;Acco{{""}}untKey=aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3cF6hJ9kL2nP5qR8sT1uV4wX7yZ0aB3dE6gH9jK2mN5pQ8rS1tU4vQ==;
            PLACEHOLDER_SB=Endpoint=sb://example.servicebus.windows.net/;SharedAccessKeyName=Policy;SharedAccessKey=YOUR_SHARED_ACCESS_KEY_HERE_EXAMPLE
            """;
        var azRes = AustralianClassifierEngine.ClassifyText(azureBusAndCosmos, "appsettings.env");
        Assert.Single(azRes.Hits, h => h.MaskedValue == "[REDACTED AZURE SERVICE BUS CREDENTIAL]");
        Assert.Single(azRes.Hits, h => h.MaskedValue == "[REDACTED AZURE COSMOS DB CREDENTIAL]");

        // 4. Australian mobile & landline phone numbers MUST yield 0 false positives
        var auPhones = """
            Agency Reception Phone: (02) 6212 3456
            Duty Officer Mobile: 0412 345 678
            International Tel: +61 412 345 678
            Toll Free Hotline: 1300 654 321 / 1800 123 456
            """;
        Assert.Empty(AustralianClassifierEngine.ClassifyText(auPhones, "contacts.txt").Hits);
    }

    [Fact]
    public void Logfmt_PostgresCopyFromStdin_AmqpLdapSmtpSentryAndYarnrc_WorkAccurately()
    {
        // 1. Structured Go/Kubernetes logfmt (.log): order_id isolated from employee_tfn + Sentry DSN detected
        var logfmt = """
            ts=2026-12-25T10:15:00Z level=error service=claims-worker order_id=865414088 employee_tfn="123 456 782"
            ts=2026-12-25T10:15:01Z level=warn service=claims-worker sentry_dsn=https://9f3c7e1a5b2d8046e1c9a3f7d5b20846@o450123.ingest.sentry.io/7654321
            """;
        var logRes = AustralianClassifierEngine.ClassifyText(logfmt, "claims-worker.log");
        Assert.Equal("logfmt", logRes.FormatInspected);
        Assert.Single(logRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id strictly isolated!
        Assert.Single(logRes.Hits, h => h.MaskedValue == "[REDACTED SENTRY DSN]");

        // 2. PostgreSQL native pg_dump COPY ... FROM stdin; tab-delimited isolation
        var pgDump = """
            -- OFFICIAL: Sensitive
            COPY public.staff_payroll (order_id, employee_tfn, medicare_number, notes) FROM stdin;
            865 414 088	123 456 782	2428 77910 1	\N
            \.
            """;
        var pgRes = AustralianClassifierEngine.ClassifyText(pgDump, "pg-backup.sql");
        Assert.Equal("sql", pgRes.FormatInspected);
        Assert.Equal(PspfLevels.OfficialSensitive, pgRes.Pspf.HighestLevel);
        Assert.Single(pgRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(ClassifierRuleIds.AuMedicare, pgRes.UniqueRuleIds);

        // 3. AMQP (RabbitMQ), LDAPS, and SMTPS credential URIs (real vs localhost/example/placeholder)
        var serviceUris = """
            BROKER_URI=amqps://mq_prod:S3cur3R4bb1tMq99!@broker.agency.internal:5671/vhost
            LDAP_URI=ldaps://svc_bind:S3cur3Ld4pB1nd99!@ad.agency.internal:636
            SMTP_URI=smtps://mail_relay:S3cur3SmTpR3l4y!@mail.agency.internal:465
            DEV_LOCAL=amqp://guest:S3cur3L0c4lP4ss!@localhost:5672/
            DOC_EXAMPLE=ldaps://svc:changeme12345@ldap.example.com:636
            """;
        var uriRes = AustralianClassifierEngine.ClassifyText(serviceUris, "services.env");
        Assert.Equal(3, uriRes.Hits.Count(h => h.MaskedValue == "[REDACTED SERVICE CREDENTIAL URI]"));

        // 4. Yarn Berry .yarnrc.yml npmAuthToken (real vs ${ENV} interpolation)
        var yarnrc = """
            npmRegistries:
              "https://npm.pkg.agency.gov.au":
                npmAuthToken: "aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA"
              "https://registry.yarnpkg.com":
                npmAuthToken: "${YARN_NPM_AUTH_TOKEN}"
            """;
        var yarnRes = AustralianClassifierEngine.ClassifyText(yarnrc, ".yarnrc.yml");
        Assert.Single(yarnRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken);
    }

    [Fact]
    public void KubeconfigTokens_NewRelicDatadogOktaMailgunTelegram_AndZeroWidthEvasion_WorkAccurately()
    {
        // 1. Kubernetes kubeconfig plaintext bearer token (real vs placeholder)
        var kubeconfig = """
            apiVersion: v1
            kind: Config
            current-context: prod-sydney-aks
            clusters:
              - name: prod-sydney-aks
            users:
              - name: platform-admin
                user:
                  token: k8s_sovereign_bearer_token_9x7m2p4q8r1w6z
            """;
        var kubeRes = AustralianClassifierEngine.ClassifyText(kubeconfig, "kubeconfig.yaml");
        Assert.Single(kubeRes.Hits, h => h.MaskedValue == "[REDACTED KUBECONFIG CREDENTIAL]");

        // 2. New Relic, Datadog, Okta SSWS, Mailgun, and Telegram Bot tokens
        var saasTokens = $$"""
            NEW_RELIC_API_KEY=NRAK{{""}}-A1B2C3D4E5F6G7H8J9K0M1N2P3Q
            DD_API_KEY=9f3c7e1a5b2d8046e1c9a3f7d5b20846
            Authorization: SSWS 00aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcd
            MAILGUN_API_KEY=key-{{""}}9f3c7e1a5b2d8046e1c9a3f7d5b20846
            TELEGRAM_BOT_TOKEN=1234{{""}}56789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawE
            """;
        var tokRes = AustralianClassifierEngine.ClassifyText(saasTokens, "observability.env");
        Assert.Equal(5, tokRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.Contains(tokRes.Hits, h => h.MaskedValue == "[REDACTED OKTA API TOKEN]");
        Assert.Contains(tokRes.Hits, h => h.MaskedValue == "[REDACTED TELEGRAM BOT TOKEN]");

        // Bare hex / unrelated key- without Mailgun context MUST yield 0 hits!
        var benignHashes = "sha1_commit=9f3c7e1a5b2d8046e1c9a3f7d5b20846\ncache_entry=key-" + "9f3c7e1a5b2d8046e1c9a3f7d5b20846\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(benignHashes, "build.txt").Hits);

        // 3. Zero-width & soft-hyphen Unicode obfuscation evasion MUST be defeated completely
        var obfuscated = "PRO\u200BTECTED // CAB\u200BINET\nTax File Number: 123\u200B456\u00AD782\nMedicare Card: 2428\u00A077910\u200B1\n";
        var evasionRes = AustralianClassifierEngine.ClassifyText(obfuscated, "obfuscated-leak.txt");
        Assert.Equal(PspfLevels.Protected, evasionRes.Pspf.HighestLevel);
        Assert.Contains("CABINET", evasionRes.Pspf.Caveats);
        Assert.Contains(ClassifierRuleIds.AuTfn, evasionRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuMedicare, evasionRes.UniqueRuleIds);
    }
}
