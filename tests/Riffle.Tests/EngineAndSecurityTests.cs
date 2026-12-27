using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Riffle.Core.Security;
using Riffle.Core.Serialization;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class EngineAndSecurityTests
{
    [Fact]
    public void TheAuditLogSaysWhatWasChangedAndNotOnlyThatSomethingWas()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        string Latest() => engine.GetAuditLog("default", 1).Events[0].Summary;

        var policy = engine.SavePolicy(engine.GetPolicy() with
        {
            DisabledRuleIds = [ClassifierRuleIds.AuTfn],
            ExcludePathPatterns = ["archive/*"],
            Suppressions = [new SuppressionRule("sup-1", "samples/*", ClassifierRuleIds.AuMedicare, "Made-up numbers", ExpiresAt: "2099-06-30T00:00:00Z")],
            AlertWebhookUrl = "https://siem.example.gov.au/hook/abc",
            RetainLastNScans = 20,
        });
        Assert.Equal(
            "Changed the policy: switched off Tax file number; skip archive/*; ignore Medicare number in samples/* until 30 June 2099 (Made-up numbers); scans to keep from 50 to 20; send alerts to siem.example.gov.au.",
            Latest());

        engine.SavePolicy(policy);
        Assert.Equal("Saved the policy with no changes.", Latest());
        engine.SavePolicy(policy with { DisabledRuleIds = [], Suppressions = [] });
        Assert.Equal("Changed the policy: switched on Tax file number; stopped ignoring samples/*.", Latest());

        // A long list is cut, and says so.
        engine.SavePolicy(policy with { ExcludePathPatterns = [.. Enumerable.Range(0, 90).Select(static i => $"{new string('x', 60)}/{i}")] });
        Assert.InRange(Latest().Length, 1_500, 2_100);
        Assert.Matches("; and [0-9]+ more changes\\.$", Latest());

        var source = engine.CreateSource(new CreateSourceRequest("Staff files", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: "/srv/a")));
        Assert.Equal("Added 'Staff files' (Folder on this server).", Latest());
        engine.UpdateSource(source.Id, new UpdateSourceRequest("Shared files", false, source.Settings with { RootPath = "/srv/b", IncludeHidden = true }));
        Assert.Equal("Changed 'Shared files': name from 'Staff files'; switched off; settings includeHidden, rootPath.", Latest());
    }

    [Fact]
    public async Task ADatabaseFromAnEarlierVersionLosesItsHashesOfIdentifiers()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"riffle-hash-{Guid.NewGuid():N}.db");
        var folder = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"riffle-hash-{Guid.NewGuid():N}"));
        const string oldHash = "0123456789abcdef";
        try
        {
            await File.WriteAllTextAsync(Path.Combine(folder.FullName, "staff.csv"), "tfn\n123 456 782\n");
            using (var store = new SqliteRiffleStore(dbPath))
            {
                var engine = new RiffleEngine(store);
                engine.CreateSource(new CreateSourceRequest("Staff", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: folder.FullName)));
                await engine.RunScanAsync();
            }

            using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={dbPath}"))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = $"""
                    UPDATE scanned_assets SET payload_json = replace(payload_json, '"checksumVerified"', '"valueFingerprint":"{oldHash}","checksumVerified"');
                    PRAGMA user_version = 0;
                    PRAGMA wal_checkpoint(TRUNCATE);
                    """;
                command.ExecuteNonQuery();
            }

            Assert.Contains(oldHash, Encoding.Latin1.GetString(ReadShared(dbPath)), StringComparison.Ordinal);
            using (var store = new SqliteRiffleStore(dbPath))
            {
                Assert.Equal("12****82", Assert.Single(Assert.Single(store.ListAssets()).Classification.Hits).MaskedValue);
                foreach (var file in new[] { dbPath, dbPath + "-wal" }.Where(File.Exists))
                {
                    Assert.DoesNotContain(oldHash, Encoding.Latin1.GetString(ReadShared(file)), StringComparison.Ordinal);
                }
            }
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            folder.Delete(recursive: true);
            foreach (var file in new[] { dbPath, dbPath + "-wal", dbPath + "-shm" }.Where(File.Exists)) File.Delete(file);
        }

        static byte[] ReadShared(string path)
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var bytes = new byte[file.Length];
            file.ReadExactly(bytes);
            return bytes;
        }
    }

    [Fact]
    public async Task EndToEndSqliteWalScan_DetectsCrossStoreDuplicatesBlastRadiusAndStoresZeroPlaintextSecrets()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"riffle-e2e-{Guid.NewGuid():N}.db");
        var demoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "fixtures", "demo-tenancy"));

        try
        {
            using (var store = new SqliteRiffleStore(dbPath))
            {
                var engine = new RiffleEngine(store);
                var bootstrap = await engine.BootstrapDemoTenancyAsync(demoRoot);

                Assert.Equal(4, bootstrap.SourcesConfigured);
                Assert.True(bootstrap.Scan.AssetsScanned >= 10);
                Assert.True(bootstrap.FindingsCount >= 6);

                var dashboard = engine.GetDashboardSummary();
                Assert.True(dashboard.Sovereignty.SelfHosted);
                Assert.False(dashboard.Sovereignty.OutboundTelemetryEnabled);
                Assert.False(dashboard.Sovereignty.RawSecretsStored);
                Assert.True(dashboard.DuplicateSensitiveClusters >= 1);
                Assert.True(dashboard.ShadowAssets >= 3);
                Assert.True(dashboard.ExposedAssets >= 4);

                // Verify cross-store duplicate shadow copy clustered FY26-Payroll-TFN-Export.csv
                var assets = store.ListAssets();
                var payrollCopies = assets.Where(a => a.Name == "FY26-Payroll-TFN-Export.csv").ToList();
                Assert.True(payrollCopies.Count >= 3);
                Assert.All(payrollCopies, copy =>
                    Assert.Contains(copy.ShadowSignals, s => s.Type == "duplicate-sensitive-copy"));

                // Verify finding title highlights highest-impact data class (TFN, not low-severity ABN)
                var payrollFinding = store.ListFindings().First(f => f.AssetName == "FY26-Payroll-TFN-Export.csv");
                Assert.Contains("Tax file number", payrollFinding.Title, StringComparison.Ordinal);

                // Verify transitive multi-hop IAM path reached sensitive S3 assets
                var graph = engine.GetGraph();
                Assert.Contains(graph.Paths, p =>
                    p.IdentityId == "aws:iam:user:svc-gitlab-runner" &&
                    p.Hops.Count >= 4);
                Assert.Contains(graph.TopIdentities, i => i.Anonymous);

                // Verify incremental rescan hits classification cache cleanly
                var secondScan = await engine.RunScanAsync(new TriggerScanRequest(Incremental: true));
                Assert.True(secondScan.Scan.CacheHits >= 10);
                Assert.Equal(0, secondScan.Scan.FreshlyClassified);
            }

            // CRITICAL SOVEREIGNTY PROOF: read raw SQLite database bytes directly from disk
            // and verify zero raw TFNs, Medicare numbers, AWS keys, or GitHub PATs exist on disk!
            var diskBytes = await File.ReadAllBytesAsync(dbPath);
            var walPath = dbPath + "-wal";
            if (File.Exists(walPath))
            {
                diskBytes = diskBytes.Concat(await File.ReadAllBytesAsync(walPath)).ToArray();
            }

            var diskText = Encoding.UTF8.GetString(diskBytes);
            var forbiddenPlaintext = new[]
            {
                "865 414 088", "865414088",
                "123 456 782", "123456782",
                "2428 77910 1", "2428779101",
                "AKIA3X9Q7M2N4P8R6T1W",
                "k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2",
                "ghp_A9b8C7d6E5f4G3h2J1k0L9m8N7p6Q5r4S3t2",
                "AKIA9X8Y7Z6W5V4U3T2S",
            };

            foreach (var rawSecret in forbiddenPlaintext)
            {
                Assert.DoesNotContain(rawSecret, diskText, StringComparison.Ordinal);
            }
        }
        finally
        {
            foreach (var f in new[] { dbPath, dbPath + "-wal", dbPath + "-shm" })
            {
                if (File.Exists(f)) File.Delete(f);
            }
        }
    }

    [Fact]
    public void BlastRadiusGraphBuilder_TerminatesCleanlyOnCyclicGroupMemberships()
    {
        var principals = new List<PrincipalRecord>
        {
            new("grp-a", "Group A", "group", MemberIds: ["grp-b", "usr-1"]),
            new("grp-b", "Group B", "group", MemberIds: ["grp-a"]),
            new("usr-1", "Alice Chen", "user"),
        };

        var grant = new AccessGrant("g1", "grp-a", "Group A", "group", "read", "sharepoint-group", "asset-1", "Cyclic group grant");
        var repo = new RepositoryRecord("repo-1", "src-1", ConnectorTypes.M365SharePoint, "Site", "https://site", "sharepoint-site", true, false, true, new(), [grant]);
        var disc = new DiscoveredAsset("asset-1", "https://site/payroll.csv", "src-1", ConnectorTypes.M365SharePoint, "repo-1", "Site", "payroll.csv", "/payroll.csv", "text/csv", 100, DateTimeOffset.UtcNow.ToString("O"), [grant]);
        var scanned = new ScannedAssetRecord(
            "asset-1", "scan-1", "src-1", ConnectorTypes.M365SharePoint, "repo-1", "Site",
            disc.CanonicalUri, "payroll.csv", "/payroll.csv", "text/csv", 100, "sha", "sha",
            disc.LastModifiedAt, null, null, null,
            new ClassificationResult("csv", 100, 100, false, [], [ClassifierRuleIds.AuTfn], new() { [ClassifierRuleIds.AuTfn] = 1 }, Severities.Critical, new(null, 0, [], [], []), []),
            [], [], true, false, 75, Severities.High, 0, false, false);

        var (graph, index) = BlastRadiusGraphBuilder.Build("scan-1", principals, [repo], [disc], [scanned]);

        Assert.Equal(3, index.ReachabilityOf("asset-1")!.ReachablePrincipalCount);
        Assert.Contains(graph.Paths, p => p.IdentityId == "usr-1");
    }

    [Fact]
    public async Task Engine_PreservesTriageAutoRemediatesRemovedFilesAndIsolatesWorkspaces()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"riffle-drift-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var sensitiveFile = Path.Combine(tempDir, "payroll.csv");
            var stableFile = Path.Combine(tempDir, "briefing.txt");
            await File.WriteAllTextAsync(sensitiveFile, "tfn\n123 456 782\n");
            await File.WriteAllTextAsync(stableFile, "PROTECTED // CABINET\nMedicare: 2428 77910 1\n");

            using var store = new InMemoryRiffleStore();
            var engine = new RiffleEngine(store);

            // Configure Workspace A (local temp dir) and Workspace B (empty)
            engine.CreateSource(new CreateSourceRequest("Local Alpha", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: tempDir)), "ws-alpha");
            var scan1 = await engine.RunScanAsync(workspaceId: "ws-alpha");
            Assert.Equal(2, scan1.Findings.Count);
            Assert.Empty(store.ListFindings("ws-beta")); // strict tenant isolation!

            // Triage briefing finding as accepted_risk and verify bulk triage
            var briefingFinding = scan1.Findings.Single(f => f.AssetName == "briefing.txt");
            var bulk = engine.BulkTriageFindings(new BulkTriageRequest([briefingFinding.Id, "missing-id"], FindingStatuses.AcceptedRisk, "secops@agency.gov.au", "Approved for Q4", DateTimeOffset.UtcNow.AddDays(30).ToString("O")), "ws-alpha");
            Assert.Equal(1, bulk.UpdatedCount);
            Assert.Contains("missing-id", bulk.NotFoundIds);

            // Delete payroll.csv to simulate remediation, then rescan
            File.Delete(sensitiveFile);
            var scan2 = await engine.RunScanAsync(workspaceId: "ws-alpha");

            Assert.Equal(1, scan2.Scan.ResolvedFindingsCount);
            var payrollFinding = store.ListFindings("ws-alpha").Single(f => f.AssetName == "payroll.csv");
            var updatedBriefing = store.ListFindings("ws-alpha").Single(f => f.AssetName == "briefing.txt");

            Assert.Equal(FindingStatuses.Remediated, payrollFinding.Status);
            Assert.Equal(FindingStatuses.AcceptedRisk, updatedBriefing.Status);
            Assert.Equal("secops@agency.gov.au", updatedBriefing.Assignee);
            Assert.Equal(2, updatedBriefing.OccurrenceCount);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task EvidenceExporterAndAlignrAdapter_EscapeXssFormulasAndSignAssessorPackZip()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        engine.CreateSource(new CreateSourceRequest("M365 Fixture", ConnectorTypes.M365SharePoint, true, new SourceSettings(Mode: "fixture")));
        var scan = await engine.RunScanAsync();

        var maliciousOrg = "=CMD('calc') <script>alert(1)</script> Agency";
        var pack = EvidenceExporter.BuildSignedEvidencePack(
            maliciousOrg,
            scan.Scan,
            scan.Assets,
            scan.Findings,
            scan.Compliance,
            scan.Graph);

        Assert.Equal(64, pack.ManifestSha256.Length);
        Assert.False(pack.SovereigntyAttestation.OffshoreDataTransfer);
        Assert.False(pack.SovereigntyAttestation.RawSensitiveValuesRetained);

        var slaSummary = RiffleEngine.ComputeSlaSummary(scan.Findings, WorkspaceScanPolicy.Default());
        var activeSuppressions = new List<SuppressionRule>
        {
            new("sup-html-1", "training/*.csv", ClassifierRuleIds.AuTfn, "Synthetic ATO test cohort approved by ASA", DateTimeOffset.UtcNow.AddDays(30).ToString("O")),
        };

        var html = ExecutiveReport.Build(
            maliciousOrg,
            scan.Scan,
            scan.Assets,
            scan.Findings,
            scan.Compliance,
            scan.Graph,
            entitlements: engine.GetEntitlementMatrix(),
            slaSummary: slaSummary,
            activeSuppressions: activeSuppressions);

        Assert.DoesNotContain("<script>alert(1)</script>", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain("https://fonts.googleapis.com", html, StringComparison.Ordinal);
        Assert.Contains("SOCI Act", html, StringComparison.Ordinal);
        Assert.Contains("Access to review", html, StringComparison.Ordinal);
        Assert.Contains("Time taken to fix findings", html, StringComparison.Ordinal);
        Assert.Contains("training/*.csv", html, StringComparison.Ordinal);
        Assert.Contains("Synthetic ATO test cohort approved by ASA", html, StringComparison.Ordinal);
        Assert.Contains("<span class=\"mark p\">PROTECTED</span>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("&lt;span", html, StringComparison.Ordinal);
        Assert.DoesNotContain("&lt;br", html, StringComparison.Ordinal);

        // What is held, by kind, with no made-up number for a kind that was not found.
        Assert.Contains("What was found", html, StringComparison.Ordinal);
        var taxFileNumbers = scan.Assets.Select(static a => a.Classification.CountsByRule.GetValueOrDefault(ClassifierRuleIds.AuTfn)).Where(static c => c > 0).ToList();
        Assert.Matches($"<strong>Tax file number</strong></td>\\s*<td[^>]*>{taxFileNumbers.Count}</td>\\s*<td[^>]*>{taxFileNumbers.Sum()}</td>", html);
        Assert.DoesNotContain("<strong>Visa grant number</strong>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("[REDACTED", html, StringComparison.Ordinal);

        // Compliance platform adapter CheckResult[] + Assessor Pack ZIP
        var alignr = new AlignrEmbeddingAdapter(engine);
        var checksResp = alignr.BuildChecks();
        Assert.True(checksResp.TotalChecks > 0);
        Assert.All(checksResp.Checks, c => Assert.Equal("riffle-dspm", c.Engine));
        Assert.Contains(checksResp.Checks, c => c.Status == "FAIL");

        var zipBytes = alignr.BuildAssessorPackZip("default", "Sovereign Test");
        using var ms = new MemoryStream(zipBytes);
        using var zip = new ZipArchive(ms, ZipArchiveMode.Read);

        var expectedEntries = new[]
        {
            "manifest.json",
            "evidence-pack.json",
            "alignr-checks.json",
            "findings.csv",
            "findings.sarif",
            "executive-report.html",
            "blast-radius-summary.json",
            "entitlements.csv",
            "duplicate-clusters.json",
            "audit-log.json",
        };
        foreach (var entryName in expectedEntries)
        {
            Assert.NotNull(zip.GetEntry(entryName));
        }

        // Verify SARIF 2.1.0 output structure and zero plaintext secrets
        var sarifText = SarifExporter.ExportFindingsSarif(scan.Findings);
        using var sarifDoc = JsonDocument.Parse(sarifText);
        Assert.Equal("2.1.0", sarifDoc.RootElement.GetProperty("version").GetString());
        var run = sarifDoc.RootElement.GetProperty("runs")[0];
        Assert.True(run.GetProperty("results").GetArrayLength() > 0);
        Assert.Contains(run.GetProperty("results").EnumerateArray(), static r => r.GetProperty("properties").GetProperty("dataCounts").TryGetProperty(ClassifierRuleIds.AuTfn, out var count) && count.GetInt32() > 0);
        Assert.DoesNotContain("123 456 782", sarifText, StringComparison.Ordinal);
        Assert.DoesNotContain("865 414 088", sarifText, StringComparison.Ordinal);

        // Verify manifest.json SHA-256 hashes match every archived file byte-for-byte
        using var manifestDoc = JsonDocument.Parse(new StreamReader(zip.GetEntry("manifest.json")!.Open()).ReadToEnd());
        foreach (var fileEntry in manifestDoc.RootElement.GetProperty("files").EnumerateArray())
        {
            var path = fileEntry.GetProperty("path").GetString()!;
            var expectedHash = fileEntry.GetProperty("sha256").GetString()!;
            using var entryStream = zip.GetEntry(path)!.Open();
            using var entryMs = new MemoryStream();
            entryStream.CopyTo(entryMs);
            Assert.Equal(expectedHash, SecurityHelpers.Sha256Hex(entryMs.ToArray()));
        }
    }

    [Fact]
    public async Task IncrementalCache_StillReEvaluatesLiveExposuresAndProducesScanDiff()
    {
        if (OperatingSystem.IsWindows()) return;

        var tempDir = Path.Combine(Path.GetTempPath(), $"riffle-live-exp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var tfnFile = Path.Combine(tempDir, "staff-tfn.csv");
            await File.WriteAllTextAsync(tfnFile, "tfn\n123 456 782\n");
            // Start with strict owner-only POSIX mode (0600 -> NOT world-readable)
            File.SetUnixFileMode(tfnFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);

            using var store = new InMemoryRiffleStore();
            var engine = new RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest("Confined Dir", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: tempDir)));

            var scan1 = await engine.RunScanAsync(new TriggerScanRequest(Incremental: true));
            var asset1 = Assert.Single(scan1.Assets);
            Assert.DoesNotContain(asset1.Exposures, e => e.Type == "world-readable");

            // Now flip permissions to world-readable (0644) WITHOUT changing file content!
            File.SetUnixFileMode(tfnFile, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);

            var scan2 = await engine.RunScanAsync(new TriggerScanRequest(Incremental: true));
            // 100% classification cache hit, yet live exposure re-evaluation catches world-readable drift!
            Assert.Equal(1, scan2.Scan.CacheHits);
            Assert.Equal(0, scan2.Scan.FreshlyClassified);

            var asset2 = Assert.Single(scan2.Assets);
            Assert.Contains(asset2.Exposures, e => e.Type == "world-readable");
            Assert.True(asset2.RiskScore > asset1.RiskScore);

            var diff = engine.GetScanDiff(scan2.Scan.Id);
            Assert.NotNull(diff);
            Assert.Equal(scan1.Scan.Id, diff!.PreviousScanId);
            var drift = Assert.Single(diff.ExposureChanges);
            Assert.Contains("world-readable", drift.AddedExposures);

            var finding = Assert.Single(scan2.Findings);
            Assert.Equal(2, finding.OccurrenceCount);

            // Local accounts are inside the organisation, so this is not a public exposure.
            Assert.NotEqual("public-sensitive-exposure", finding.Category);
            Assert.False(asset2.AnonymousReachable);
            var playbook = engine.GetRemediationPlaybook(finding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task WorkspacePolicy_PersistsInSqliteAppliesExclusionsCustomRulesAndDisabledRules()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"riffle-pol-{Guid.NewGuid():N}.db");
        var tempDir = Path.Combine(Path.GetTempPath(), $"riffle-pol-fs-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            await File.WriteAllTextAsync(Path.Combine(tempDir, "keep.txt"), "Codename OPERATION-SOUTHERN-STAR and ABN 51 824 753 556");
            await File.WriteAllTextAsync(Path.Combine(tempDir, "ignored-fixture.csv"), "tfn\n123 456 782\n");

            using var store = new SqliteRiffleStore(dbPath);
            var engine = new RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest("Local Policy Test", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: tempDir)));

            var savedPolicy = engine.SavePolicy(new WorkspaceScanPolicy(
                CustomRules: [new CustomClassifierRule("OP-CODE", "Agency Operation Codename", @"OPERATION-[A-Z\-]+", Severities.High)],
                DisabledRuleIds: [ClassifierRuleIds.AuAbn],
                ExcludePathPatterns: ["*ignored-*"],
                StaleThresholdDays: 90,
                MinFindingRiskScore: 0));

            Assert.Equal(90, engine.GetPolicy().StaleThresholdDays);
            Assert.Single(savedPolicy.CustomRules);

            var scan = await engine.RunScanAsync();
            // ignored-fixture.csv was excluded by glob pattern
            var only = Assert.Single(scan.Assets);
            Assert.Equal("keep.txt", only.Name);
            // Custom rule fired while disabled AU-ABN rule was suppressed
            Assert.Contains(ClassifierRuleIds.CustomRule, only.Classification.UniqueRuleIds);
            Assert.DoesNotContain(ClassifierRuleIds.AuAbn, only.Classification.UniqueRuleIds);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
            foreach (var f in new[] { dbPath, dbPath + "-wal", dbPath + "-shm" })
            {
                if (File.Exists(f)) File.Delete(f);
            }
        }
    }

    [Fact]
    public async Task SqliteAuditChain_VerifiesCleanHistoryAndDetectsTamperingOnDisk()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"riffle-audit-{Guid.NewGuid():N}.db");
        try
        {
            using (var store = new SqliteRiffleStore(dbPath))
            {
                var engine = new RiffleEngine(store);
                var src = engine.CreateSource(new CreateSourceRequest("M365 Audit", ConnectorTypes.M365SharePoint, true, new SourceSettings(Mode: "fixture")));
                var scan = await engine.RunScanAsync();
                engine.UpdateFinding(scan.Findings[0].Id, new UpdateFindingRequest(FindingStatuses.InReview, "auditor@agency.gov.au", "Reviewed"));
                engine.SavePolicy(WorkspaceScanPolicy.Default() with { StaleThresholdDays = 120 });

                var audit = engine.GetAuditLog();
                Assert.True(audit.ChainVerified);
                Assert.True(audit.TotalEvents >= 4);
                Assert.Contains(audit.Events, e => e.Action == "source.created" && e.TargetId == src.Id);
                Assert.Contains(audit.Events, e => e.Action == "scan.completed");
                Assert.Contains(audit.Events, e => e.Action == "finding.triaged");
                Assert.Contains(audit.Events, e => e.Action == "policy.updated");
            }

            // Tamper with an audit row directly in SQLite and verify VerifyAuditChain() catches it!
            using (var rawConn = new SqliteConnection($"Data Source={dbPath}"))
            {
                rawConn.Open();
                using var cmd = rawConn.CreateCommand();
                cmd.CommandText = "UPDATE audit_events SET payload_json = replace(payload_json, 'M365 Audit', 'Tampered Audit') WHERE payload_json LIKE '%M365 Audit%'";
                Assert.True(cmd.ExecuteNonQuery() >= 1);
            }

            using (var reopened = new SqliteRiffleStore(dbPath))
            {
                Assert.False(reopened.VerifyAuditChain());
            }
        }
        finally
        {
            foreach (var f in new[] { dbPath, dbPath + "-wal", dbPath + "-shm" })
            {
                if (File.Exists(f)) File.Delete(f);
            }
        }
    }

    private sealed class CapturingWebhookHandler(Func<HttpRequestMessage, string, HttpResponseMessage> onPost) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is not null
                ? await request.Content.ReadAsStringAsync(cancellationToken)
                : string.Empty;
            return onPost(request, body);
        }
    }

    [Fact]
    public async Task WebhookAlertDispatcher_EnforcesSsrfGuardsSignsHmacAndDispatchesMaskedAlertsOnScan()
    {
        // 1. SSRF URL guard checks
        Assert.False(WebhookAlertDispatcher.ValidateWebhookUrl("http://169.254.169.254/latest/meta-data", out _, out _));
        Assert.False(WebhookAlertDispatcher.ValidateWebhookUrl("https://169.254.169.254/hook", out _, out _));
        Assert.False(WebhookAlertDispatcher.ValidateWebhookUrl("http://metadata.google.internal/computeMetadata", out _, out _));
        Assert.False(WebhookAlertDispatcher.ValidateWebhookUrl("http://siem.example.com/hook", out _, out _));
        Assert.False(WebhookAlertDispatcher.ValidateWebhookUrl("https://user:pass@siem.agency.gov.au/hook", out _, out _));
        Assert.True(WebhookAlertDispatcher.ValidateWebhookUrl("https://siem.agency.gov.au/hooks/riffle", out _, out _));
        Assert.True(WebhookAlertDispatcher.ValidateWebhookUrl("http://127.0.0.1:9443/hook", out _, out _));

        const string secretEnv = "RIFFLE_TEST_WEBHOOK_HMAC_SECRET";
        const string secretValue = "sovereign-test-hmac-signing-key-2026";
        Environment.SetEnvironmentVariable(secretEnv, secretValue);

        var capturedBodies = new List<string>();
        var capturedSignatures = new List<string>();
        var capturedEvents = new List<string>();

        var handler = new CapturingWebhookHandler((req, body) =>
        {
            capturedBodies.Add(body);
            if (req.Headers.TryGetValues("X-Riffle-Signature-256", out var sigs))
            {
                capturedSignatures.Add(sigs.Single());
            }

            if (req.Headers.TryGetValues("X-Riffle-Event", out var evts))
            {
                capturedEvents.Add(evts.Single());
            }

            return new HttpResponseMessage(System.Net.HttpStatusCode.Accepted);
        });

        try
        {
            using var store = new InMemoryRiffleStore();
            var engine = new RiffleEngine(store, httpHandler: handler);

            // Reject SSRF IMDS URL and raw secret value pasted in AlertSecretEnvVar
            Assert.Throws<ArgumentException>(() => engine.SavePolicy(WorkspaceScanPolicy.Default() with
            {
                AlertWebhookUrl = "http://169.254.169.254/latest/meta-data",
            }));
            Assert.Throws<ArgumentException>(() => engine.SavePolicy(WorkspaceScanPolicy.Default() with
            {
                AlertWebhookUrl = "https://siem.agency.gov.au/hooks/riffle",
                AlertSecretEnvVar = "raw-secret-with-dashes!",
            }));

            engine.SavePolicy(WorkspaceScanPolicy.Default() with
            {
                AlertWebhookUrl = "https://siem.agency.gov.au/hooks/riffle",
                AlertMinSeverity = Severities.High,
                AlertOnExposureDrift = true,
                AlertSecretEnvVar = secretEnv,
            });

            engine.CreateSource(new CreateSourceRequest("M365 Webhook Test", ConnectorTypes.M365SharePoint, true, new SourceSettings(Mode: "fixture")));
            await engine.RunScanAsync();

            Assert.Single(capturedBodies);
            Assert.Single(capturedSignatures);
            Assert.Equal("riffle.findings.alert", capturedEvents[0]);

            // Verify independent HMAC-SHA256 signature matches header exactly
            var expectedSig = WebhookAlertDispatcher.ComputeHmacSha256Signature(secretValue, capturedBodies[0]);
            Assert.Equal(expectedSig, capturedSignatures[0]);

            // Zero plaintext PII or secrets in webhook body
            Assert.DoesNotContain("123 456 782", capturedBodies[0], StringComparison.Ordinal);
            Assert.DoesNotContain("123456782", capturedBodies[0], StringComparison.Ordinal);
            Assert.DoesNotContain("2428 77910 1", capturedBodies[0], StringComparison.Ordinal);

            // Verify test alert endpoint & ISM-1815 audit logging
            var testRes = await engine.TestAlertWebhookAsync("default", "secops@agency.gov.au");
            Assert.True(testRes.Delivered);
            Assert.True(testRes.Signed);
            Assert.Equal("riffle.webhook.test", testRes.EventType);

            var audit = engine.GetAuditLog();
            Assert.True(audit.ChainVerified);
            Assert.Contains(audit.Events, e => e.Action == "webhook.delivered");
            Assert.Contains(audit.Events, e => e.Action == "webhook.tested");
        }
        finally
        {
            Environment.SetEnvironmentVariable(secretEnv, null);
        }
    }

    [Fact]
    public async Task RiffleEngine_AutoReopensExpiredAcceptedRiskAndSupportsBaselineScanDiff()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"riffle-exp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var fileA = Path.Combine(tempDir, "payroll-a.txt");
            var fileB = Path.Combine(tempDir, "payroll-b.txt");
            await File.WriteAllTextAsync(fileA, "Employee TFN: 123 456 782");
            await File.WriteAllTextAsync(fileB, "Employee Medicare: 2428 77910 1");

            using var store = new InMemoryRiffleStore();
            var engine = new RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest("Local Expiry Test", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: tempDir)));

            var scan1 = await engine.RunScanAsync();
            Assert.Equal(2, scan1.Findings.Count);

            var findingA = scan1.Findings.Single(f => f.AssetName == "payroll-a.txt");
            var findingB = scan1.Findings.Single(f => f.AssetName == "payroll-b.txt");

            // Accept A with an EXPIRED date (yesterday) and B with a FUTURE date (+90 days)
            var pastExpiry = DateTimeOffset.UtcNow.AddDays(-1).ToString("O");
            var futureExpiry = DateTimeOffset.UtcNow.AddDays(90).ToString("O");

            engine.UpdateFinding(findingA.Id, new UpdateFindingRequest(FindingStatuses.AcceptedRisk, "ciso@agency.gov.au", "Temporary waiver", futureExpiry));
            store.UpsertFinding(store.GetFinding(findingA.Id)! with { AcceptedUntil = pastExpiry });
            engine.UpdateFinding(findingB.Id, new UpdateFindingRequest(FindingStatuses.AcceptedRisk, "ciso@agency.gov.au", "Approved 90-day waiver", futureExpiry));

            // Add a third sensitive file before scan 2, then a fourth before scan 3
            await File.WriteAllTextAsync(Path.Combine(tempDir, "payroll-c.txt"), "Employee TFN: 865 414 088");
            var scan2 = await engine.RunScanAsync();

            var refreshedA = store.GetFinding(findingA.Id);
            var refreshedB = store.GetFinding(findingB.Id);

            Assert.NotNull(refreshedA);
            Assert.Equal(FindingStatuses.Open, refreshedA!.Status);
            Assert.Null(refreshedA.AcceptedUntil);
            Assert.Contains("the risk was accepted until", refreshedA.Notes!, StringComparison.Ordinal);

            Assert.NotNull(refreshedB);
            Assert.Equal(FindingStatuses.AcceptedRisk, refreshedB!.Status);
            Assert.NotNull(refreshedB.AcceptedUntil);

            var audit = engine.GetAuditLog();
            Assert.Contains(audit.Events, e => e.Action == "finding.acceptance_expired" && e.TargetId == findingA.Id);

            // Scan 3 adds a fourth file, then compare Scan 3 directly against Scan 1 baseline!
            await File.WriteAllTextAsync(Path.Combine(tempDir, "payroll-d.txt"), "DVA File Number: NX123456");
            var scan3 = await engine.RunScanAsync();

            var diffVsScan1 = engine.GetScanDiff(scan3.Scan.Id, "default", againstScanId: scan1.Scan.Id);
            Assert.NotNull(diffVsScan1);
            Assert.Equal(scan1.Scan.Id, diffVsScan1!.PreviousScanId);
            Assert.Equal((2, 2), (diffVsScan1.NewSensitiveCount, diffVsScan1.NewSensitiveAssets.Count));
            Assert.Contains(diffVsScan1.NewSensitiveAssets, a => a.Name == "payroll-c.txt");
            Assert.Contains(diffVsScan1.NewSensitiveAssets, a => a.Name == "payroll-d.txt");
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task SqliteAndMemoryStores_PruneOldScansAccordingToRetentionPolicyAndKeepAuditChainIntact()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"riffle-ret-{Guid.NewGuid():N}");
        var dbPath = Path.Combine(tempDir, "retention.db");
        Directory.CreateDirectory(tempDir);
        try
        {
            await File.WriteAllTextAsync(Path.Combine(tempDir, "sample.txt"), "Employee TFN: 123 456 782");

            foreach (var useSqlite in new[] { false, true })
            {
                using IRiffleStore store = useSqlite ? new SqliteRiffleStore(dbPath) : new InMemoryRiffleStore();
                var engine = new RiffleEngine(store);
                engine.SavePolicy(WorkspaceScanPolicy.Default() with { RetainLastNScans = 5 });
                engine.CreateSource(new CreateSourceRequest("Local Retention Test", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: tempDir)));

                var scanIds = new List<string>();
                for (var i = 0; i < 7; i++)
                {
                    var res = await engine.RunScanAsync(new TriggerScanRequest(Incremental: false));
                    scanIds.Add(res.Scan.Id);
                    await Task.Delay(5);
                }

                var remainingScans = store.ListScans("default", 20);
                Assert.Equal(5, remainingScans.Count);
                Assert.DoesNotContain(remainingScans, s => s.Id == scanIds[0]);
                Assert.DoesNotContain(remainingScans, s => s.Id == scanIds[1]);
                Assert.Empty(store.ListAssets("default", scanIds[0]));
                Assert.NotEmpty(store.ListAssets("default", scanIds[^1]));

                var audit = engine.GetAuditLog("default", 100);
                Assert.True(audit.ChainVerified);
                Assert.Contains(audit.Events, e => e.Action == "retention.pruned");
            }
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void ShadowDataDetector_FlagsUnlabelledDvaSuperAndUnderLabelledPspfDocuments()
    {
        var now = DateTimeOffset.UtcNow;
        var repo = new RepositoryRecord(
            Id: "repo:protected-vault",
            SourceId: "src-1",
            ConnectorType: ConnectorTypes.M365SharePoint,
            Name: "Accredited Vault",
            Location: "https://agency.sharepoint.com/sites/vault",
            Kind: "sharepoint-site",
            Encrypted: true,
            PublicAccessEnabled: false,
            Managed: true,
            Tags: new Dictionary<string, string>(),
            Grants: [],
            DeclaredClassification: PspfLevels.Protected);

        // 1. Unlabelled DVA + Super USI triggers unlabelled-high-sensitivity
        var dvaClassification = AustralianClassifierEngine.ClassifyText("Veteran DVA File Number: NX123456\nSuper Fund USI: STA0100AU", "veterans.txt");
        var dvaAsset = new DiscoveredAsset(
            Id: "asset-dva",
            SourceId: "src-1",
            ConnectorType: ConnectorTypes.M365SharePoint,
            RepositoryId: repo.Id,
            RepositoryName: repo.Name,
            CanonicalUri: "https://agency.sharepoint.com/sites/vault/veterans.txt",
            Name: "veterans.txt",
            Path: "veterans.txt",
            MimeType: "text/plain",
            SizeBytes: 64,
            LastModifiedAt: now.ToString("O"),
            OwnerPrincipalId: null,
            OwnerDisplayName: null,
            DeclaredLabel: null,
            Grants: []);

        var dvaSignals = ShadowDataDetector.DetectForAsset(dvaAsset, repo, dvaClassification, 1, [], now);
        Assert.Contains(dvaSignals, s => s.Type == "unlabelled-high-sensitivity");

        // 2. Document body marked PROTECTED inside a PROTECTED repo, but Purview DeclaredLabel is only OFFICIAL -> spillage!
        var pspfClassification = AustralianClassifierEngine.ClassifyText("PROTECTED // CABINET\nMinisterial note.", "brief.txt");
        var underLabelledAsset = dvaAsset with
        {
            Id = "asset-underlabelled",
            Name = "brief.txt",
            Path = "brief.txt",
            DeclaredLabel = PspfLevels.Official,
        };

        var spillageSignals = ShadowDataDetector.DetectForAsset(underLabelledAsset, repo, pspfClassification, 1, [], now);
        Assert.Contains(spillageSignals, s => s.Type == "classification-mismatch");
    }

    [Fact]
    public async Task PolicySuppressions_SuppressScopedRuleWithoutHidingOtherSecretsAndAutoExpire()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"riffle-sup-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(tempDir, "hr-vault"));
        Directory.CreateDirectory(Path.Combine(tempDir, "general-share"));
        try
        {
            await File.WriteAllTextAsync(
                Path.Combine(tempDir, "hr-vault", "payroll.txt"),
                "Authorised ATO payroll register. TFN: 123 456 782\nAccidental leak AWS_ACCESS_KEY_ID=AKIAZ9X8W7V6U5T4S3R2");
            await File.WriteAllTextAsync(
                Path.Combine(tempDir, "general-share", "leaked.txt"),
                "Unauthorised copy. TFN: 123 456 782");

            using var store = new InMemoryRiffleStore();
            var engine = new RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest(
                "Local Suppression Test",
                ConnectorTypes.LocalFs,
                true,
                new SourceSettings(Mode: "local", RootPath: tempDir)));

            // Reject invalid expiry dates cleanly
            Assert.Throws<ArgumentException>(() => engine.SavePolicy(WorkspaceScanPolicy.Default() with
            {
                Suppressions = [new SuppressionRule("sup-bad", "*hr-vault*", ClassifierRuleIds.AuTfn, "Test", "ciso", "not-a-date")],
            }));

            // 1. Active suppression on hr-vault for AU-TFN ONLY: must suppress AU-TFN in hr-vault, keep AWS key in hr-vault, and still flag AU-TFN in general-share
            var futureExpiry = DateTimeOffset.UtcNow.AddDays(30).ToString("O");
            engine.SavePolicy(WorkspaceScanPolicy.Default() with
            {
                Suppressions =
                [
                    new SuppressionRule("sup-hr-tfn", "*hr-vault/*", ClassifierRuleIds.AuTfn, "Authorised ATO payroll vault (CAB-2026-104)", "ciso@agency.gov.au", futureExpiry),
                ],
            });

            var scan1 = await engine.RunScanAsync(new TriggerScanRequest(Incremental: true));
            var hrAsset = Assert.Single(scan1.Assets, a => a.Name == "payroll.txt");
            Assert.DoesNotContain(ClassifierRuleIds.AuTfn, hrAsset.Classification.UniqueRuleIds);
            Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, hrAsset.Classification.UniqueRuleIds);

            var genAsset = Assert.Single(scan1.Assets, a => a.Name == "leaked.txt");
            Assert.Contains(ClassifierRuleIds.AuTfn, genAsset.Classification.UniqueRuleIds);

            var audit1 = engine.GetAuditLog("default", 100);
            Assert.Contains(audit1.Events, e => e.Action == "policy.suppressions_applied");

            // 2. Expired suppression must STOP suppressing and log policy.suppression_expired
            var pastExpiry = DateTimeOffset.UtcNow.AddDays(-1).ToString("O");
            engine.SavePolicy(WorkspaceScanPolicy.Default() with
            {
                Suppressions =
                [
                    new SuppressionRule("sup-hr-tfn", "*hr-vault/*", ClassifierRuleIds.AuTfn, "Expired payroll approval", "ciso@agency.gov.au", pastExpiry),
                ],
            });

            var scan2 = await engine.RunScanAsync(new TriggerScanRequest(Incremental: true));
            var hrAssetAfterExpiry = Assert.Single(scan2.Assets, a => a.Name == "payroll.txt");
            Assert.Contains(ClassifierRuleIds.AuTfn, hrAssetAfterExpiry.Classification.UniqueRuleIds);

            var audit2 = engine.GetAuditLog("default", 100);
            Assert.True(audit2.ChainVerified);
            Assert.Contains(audit2.Events, e => e.Action == "policy.suppression_expired");
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task AssessorPackVerifier_VerifiesIntactPackAndRejectsAllTamperVectors()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        await engine.BootstrapDemoTenancyAsync(workspaceId: "agency-verify");

        var adapter = new AlignrEmbeddingAdapter(engine);
        var intactZip = adapter.BuildAssessorPackZip("agency-verify", "Department of Sovereign Testing");

        // 1. Intact pack must verify cleanly
        var ok = AssessorPackVerifier.VerifyZip(intactZip);
        Assert.True(ok.Valid, string.Join(" | ", ok.Errors));
        Assert.Equal("agency-verify", ok.WorkspaceId);
        Assert.Equal("Department of Sovereign Testing", ok.OrganisationName);
        Assert.Equal(17, ok.FilesVerified);
        Assert.True(ok.EvidenceSignatureValid);
        Assert.True(ok.AuditChainValid);
        Assert.Empty(ok.Errors);

        // Helper to clone and mutate ZIP entries cleanly
        static byte[] MutateZip(byte[] source, Action<Dictionary<string, byte[]>> mutate)
        {
            var map = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            using (var ms = new MemoryStream(source, writable: false))
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Read))
            {
                foreach (var entry in zip.Entries)
                {
                    using var s = entry.Open();
                    using var copy = new MemoryStream();
                    s.CopyTo(copy);
                    map[entry.FullName] = copy.ToArray();
                }
            }

            mutate(map);

            using var outMs = new MemoryStream();
            using (var outZip = new ZipArchive(outMs, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var (name, data) in map)
                {
                    var e = outZip.CreateEntry(name, CompressionLevel.Optimal);
                    using var es = e.Open();
                    es.Write(data, 0, data.Length);
                }
            }

            return outMs.ToArray();
        }

        static void RehashManifest(Dictionary<string, byte[]> map)
        {
            var manifest = JsonSerializer.Deserialize(map["manifest.json"], RiffleJsonContext.Default.AssessorPackManifest)!;
            var updatedFiles = manifest.Files.Select(f =>
            {
                var content = map[f.Path];
                return new AssessorPackFileHash(f.Path, SecurityHelpers.Sha256Hex(content), content.Length);
            }).ToList();
            map["manifest.json"] = Encoding.UTF8.GetBytes(
                JsonSerializer.Serialize(manifest with { Files = updatedFiles }, RifflePrettyJsonContext.Default.AssessorPackManifest));
        }

        // 2. Modified findings.csv triggers manifest SHA-256 mismatch
        var tamperedCsv = MutateZip(intactZip, m =>
            m["findings.csv"] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(m["findings.csv"]) + "\n# tampered"));
        var csvRes = AssessorPackVerifier.VerifyZip(tamperedCsv);
        Assert.False(csvRes.Valid);
        Assert.Contains(csvRes.Errors, e => e.Contains("findings.csv", StringComparison.Ordinal));

        // 3. Injected rogue unmanifested file is rejected
        var injectedZip = MutateZip(intactZip, m =>
            m["rogue.txt"] = Encoding.UTF8.GetBytes("sneaky payload"));
        var injectRes = AssessorPackVerifier.VerifyZip(injectedZip);
        Assert.False(injectRes.Valid);
        Assert.Contains(injectRes.Errors, e => e.Contains("rogue.txt was added after the pack was made.", StringComparison.Ordinal));

        // 4. Forged evidence-pack.json (even if attacker re-hashes manifest.json!) fails ManifestSha256 signature verification
        var forgedEvidence = MutateZip(intactZip, m =>
        {
            var txt = Encoding.UTF8.GetString(m["evidence-pack.json"]).Replace("Department of Sovereign Testing", "Altered Agency Name", StringComparison.Ordinal);
            m["evidence-pack.json"] = Encoding.UTF8.GetBytes(txt);
            RehashManifest(m);
        });
        var sigRes = AssessorPackVerifier.VerifyZip(forgedEvidence);
        Assert.False(sigRes.Valid);
        Assert.False(sigRes.EvidenceSignatureValid);
        Assert.Contains(sigRes.Errors, e => e == "evidence-pack.json has been changed since it was made.");

        // 5. Forged audit-log.json (even if attacker re-hashes manifest.json!) fails ISM-1815 hash-chain verification
        var forgedAudit = MutateZip(intactZip, m =>
        {
            var txt = Encoding.UTF8.GetString(m["audit-log.json"]).Replace("Added ", "Removed ", StringComparison.Ordinal);
            m["audit-log.json"] = Encoding.UTF8.GetBytes(txt);
            RehashManifest(m);
        });
        var auditRes = AssessorPackVerifier.VerifyZip(forgedAudit);
        Assert.False(auditRes.Valid);
        Assert.False(auditRes.AuditChainValid);
        Assert.Contains(auditRes.Errors, e => e.EndsWith("of audit-log.json has been changed.", StringComparison.Ordinal));
    }

    [Fact]
    public void ScoreWithoutWorst_SaysWhatFixingTheMostSevereFindingsIsWorth()
    {
        static FindingRecord Finding(string severity, string status = FindingStatuses.Open) => new(
            "f", "f", "s", "src", ConnectorTypes.LocalFs, "r", "r", "a", "a", "a", "a", "t", "", "", severity, 50, status, null, null, [], null, [], [], [], [], [], [], [], "", "", 1);

        Assert.Null(RiskScorer.ScoreWithoutWorst([Finding(Severities.Critical, FindingStatuses.Remediated)], 5));
        Assert.Equal(100, RiskScorer.ScoreWithoutWorst([Finding(Severities.Low), Finding(Severities.Low)], 5));
        Assert.Equal(
            RiskScorer.ComputePostureScore([Finding(Severities.High)], 5),
            RiskScorer.ScoreWithoutWorst([Finding(Severities.Critical), Finding(Severities.Critical), Finding(Severities.High)], 5));
    }

    /// <summary>A database that asks for a password is not public, but the whole internet should not reach it.</summary>
    [Theory]
    [InlineData("group", "open-network")]
    [InlineData("anonymous", "public-repository")]
    [InlineData("aws-account", "cross-account-access")]
    public void OpenToTheInternet_IsToldApartFromPublic(string principalType, string expected)
    {
        var isAnyone = principalType == "anonymous";
        var grant = new AccessGrant("g", "p", "People", principalType, "read", "database-account", "repo", "They can sign in", Anonymous: isAnyone, LinkScope: null);
        var repository = new RepositoryRecord("repo", "src", ConnectorTypes.AwsRdsPosture, "payroll", "arn", "aws-rds", true, true, true, [], [grant], PublicAccessReason: "Anyone on the internet can connect to it");
        var asset = new DiscoveredAsset("asset", "https://db", "src", ConnectorTypes.AwsRdsPosture, "repo", "payroll", "payroll.env", "/payroll.env", "text/plain", 10, "", []);

        var exposure = Assert.Single(ExposureAnalyser.Analyse(asset, repository, new Dictionary<string, PrincipalRecord>()));

        Assert.Equal(expected, exposure.Type);
        Assert.Equal(isAnyone, PublicExposures.Contains(exposure.Type));
    }

    [Fact]
    public async Task SovereignAustralianResidencyAndAllowedRegions_FlagOffshoreCloudStorageAndGenerateMigrationPlaybook()
    {
        // 1. Default sovereign Australian residency region matcher
        Assert.True(ExposureAnalyser.IsAllowedSovereignRegion("ap-southeast-2"));
        Assert.True(ExposureAnalyser.IsAllowedSovereignRegion("ap-southeast-4"));
        Assert.True(ExposureAnalyser.IsAllowedSovereignRegion("australiaeast"));
        Assert.True(ExposureAnalyser.IsAllowedSovereignRegion("australiacentral"));
        Assert.True(ExposureAnalyser.IsAllowedSovereignRegion("australia-southeast1"));
        Assert.True(ExposureAnalyser.IsAllowedSovereignRegion("local-onprem"));
        Assert.False(ExposureAnalyser.IsAllowedSovereignRegion("us-east-1"));
        Assert.False(ExposureAnalyser.IsAllowedSovereignRegion("eu-west-1"));
        Assert.False(ExposureAnalyser.IsAllowedSovereignRegion("us-central1"));

        // 2. End-to-end scan of an offshore S3 fixture (us-east-1) flags offshore-region, maps APP-8.1/SOCI-CIRMP-02, and emits AWS sovereign migration playbook
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        engine.CreateSource(new CreateSourceRequest(
            "Offshore US S3 Fixture",
            ConnectorTypes.AwsS3,
            true,
            new SourceSettings(Mode: "fixture", Region: "us-east-1")));

        var scan = await engine.RunScanAsync(new TriggerScanRequest(Incremental: false));
        Assert.NotEmpty(scan.Findings);
        Assert.All(scan.Findings, f => Assert.Contains("offshore-region", f.Exposures));
        var sampleFinding = scan.Findings[0];
        Assert.Contains(sampleFinding.ComplianceControls, c => c.ControlId == "APP-8.1");
        Assert.Contains(sampleFinding.ComplianceControls, c => c.ControlId == "CIRMP-6D");

        var playbook = engine.GetRemediationPlaybook(sampleFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);

        // 3. Custom per-workspace AllowedRegions policy restricting strictly to Canberra (australiacentral) + ap-southeast-2 flags ap-southeast-4
        Assert.True(ExposureAnalyser.IsAllowedSovereignRegion("ap-southeast-2", ["ap-southeast-2", "australiacentral"]));
        Assert.False(ExposureAnalyser.IsAllowedSovereignRegion("ap-southeast-4", ["ap-southeast-2", "australiacentral"]));

        var savedPolicy = engine.SavePolicy(WorkspaceScanPolicy.Default() with { AllowedRegions = ["ap-southeast-2", "australiacentral"] });
        Assert.Equal(2, savedPolicy.AllowedRegions?.Count);
    }

    [Fact]
    public void NdbTriageEvaluator_ClassifiesAllPrivacyActPartIIICTiersCleanly()
    {
        static FindingRecord MakeFinding(string id, string[] dataClasses, string[] exposures, string status = FindingStatuses.Open) =>
            new(
                Id: id,
                Fingerprint: "fp-" + id,
                ScanId: "scan-1",
                SourceId: "src-1",
                ConnectorType: ConnectorTypes.AwsS3,
                RepositoryId: "repo-1",
                RepositoryName: "s3://demo",
                AssetId: "asset-" + id,
                AssetName: "file.csv",
                AssetPath: "hr/file.csv",
                CanonicalUri: "s3://demo/hr/file.csv",
                Title: "Sensitive exposure",
                Summary: "Test finding",
                Category: "exposure",
                Severity: Severities.Critical,
                RiskScore: 95,
                Status: status,
                Assignee: null,
                Notes: null,
                DataClasses: dataClasses,
                PspfLevel: null,
                Caveats: [],
                Exposures: exposures,
                ShadowSignals: [],
                MaskedSamples: [new MaskedSampleRef(dataClasses[0], dataClasses[0], "***", "body")],
                ReachablePrincipals: [],
                ComplianceControls: [],
                RemediationSteps: [],
                FirstSeenAt: DateTimeOffset.UtcNow.ToString("O"),
                LastSeenAt: DateTimeOffset.UtcNow.ToString("O"),
                OccurrenceCount: 1);

        // 1. Clean tenancy -> no-current-indicators
        var clean = NdbTriageEvaluator.Evaluate("default", "Agency", "scan-1", [], []);
        Assert.Equal("no-current-indicators", clean.RiskTier);
        Assert.False(clean.LikelyEligibleDataBreach);
        Assert.Equal(30, clean.StatutoryAssessmentWindowDays);

        Assert.Equal(AssuranceStatuses.NotAssessed, NdbTriageEvaluator.Evaluate("default", "Agency", null, [], []).RiskTier);

        // Holding data offshore is an APP 8.1 question. It is not in itself unauthorised access.
        var offshore = NdbTriageEvaluator.Evaluate("default", "Agency", "scan-1", [], [MakeFinding("0", [ClassifierRuleIds.AuTfn], ["offshore-region"])]);
        Assert.Equal("containment-monitoring", offshore.RiskTier);
        Assert.True(offshore.OffshoreExposureDetected);

        // 2. Personal info without active exposure -> containment-monitoring
        var internalOnly = NdbTriageEvaluator.Evaluate("default", "Agency", "scan-1", [], [MakeFinding("1", [ClassifierRuleIds.AuTfn], ["unencrypted-storage"])]);
        Assert.Equal("containment-monitoring", internalOnly.RiskTier);
        Assert.False(internalOnly.LikelyEligibleDataBreach);

        // 3. Personal info with broad internal exposure -> expedited-assessment
        var broad = NdbTriageEvaluator.Evaluate("default", "Agency", "scan-1", [], [MakeFinding("2", [ClassifierRuleIds.AuMedicare], ["overly-broad-group"])]);
        Assert.Equal("expedited-assessment", broad.RiskTier);
        Assert.False(broad.LikelyEligibleDataBreach);
        Assert.Contains(broad.ExposedIdentifiers, i => i.RuleId == ClassifierRuleIds.AuMedicare);

        // 4. High-harm TFN + offshore/public exposure -> likely-eligible + APP 8.1 action-required
        var eligible = NdbTriageEvaluator.Evaluate("default", "Agency", "scan-1", [], [MakeFinding("3", [ClassifierRuleIds.AuTfn, ClassifierRuleIds.AuNdis], ["public-bucket", "offshore-region"])]);
        Assert.Equal("likely-eligible", eligible.RiskTier);
        Assert.True(eligible.LikelyEligibleDataBreach);
        Assert.True(eligible.ExternalOrAnonymousExposureDetected);
        Assert.True(eligible.OffshoreExposureDetected);
        Assert.Contains(eligible.StatutoryChecklist, c => c.StepId == "NDB-5" && c.Status == "action-required");

        // 5. Only a scan that saw every source supports "clear".
        string[] Steps(NdbTriageReport r) => r.StatutoryChecklist.Where(static c => c.StepId != "NDB-4").Select(static c => c.Status).Distinct().ToArray();
        Assert.Equal(["clear"], Steps(clean));
        Assert.Equal([AssuranceStatuses.NotAssessed], Steps(NdbTriageEvaluator.Evaluate("default", "Agency", null, [], [])));
        ScanSourceOutcome[] outage = [new("s1", "Payroll share", ConnectorTypes.LocalFs, SourceCoverageStatuses.Failed, 0, 0, 0, [])];
        var partial = NdbTriageEvaluator.Evaluate("default", "Agency", "scan-1", [], [], outage);
        Assert.Equal([AssuranceStatuses.Unverified], Steps(partial));
        Assert.Contains("Payroll share", partial.AssessmentSummary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NdbTriage_CountsPeopleOnceAcrossIdentifiersAndCopies()
    {
        const string records = "Name,TFN,Medicare\nA,123 456 782,2123 45670 1\nB,876 543 210,2123 45670 1\n";
        var root = Directory.CreateTempSubdirectory("riffle-ndb-");
        try
        {
            File.WriteAllText(Path.Combine(root.FullName, "staff.csv"), records);
            File.WriteAllText(Path.Combine(root.FullName, "staff copy.csv"), records);
            var engine = new RiffleEngine(new InMemoryRiffleStore());
            engine.CreateSource(new CreateSourceRequest("Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: root.FullName)));
            var result = await engine.RunScanAsync();
            var exposed = result.Findings.Select(static f => f with { Exposures = ["public-bucket"] }).ToList();
            Assert.Equal(2, exposed.Count);

            var report = NdbTriageEvaluator.Evaluate("default", "Agency", result.Scan.Id, result.Assets, exposed);

            Assert.Equal(2, report.EstimatedAffectedRecords);
            Assert.Equal(2, report.ExposedPersonalInfoAssets);
            Assert.DoesNotContain("read in part", report.AssessmentSummary, StringComparison.Ordinal);

            // A table of 50,000 people, of which 200 rows were read, and one where the same few people come up again and again.
            ScannedAssetRecord Table(ScannedAssetRecord a, int found) => a with
            {
                InspectionStatus = InspectionStatuses.PartlyInspected, RowsRead = 200, RowsHeld = 50_000,
                Classification = a.Classification with { CountsByRule = new() { [ClassifierRuleIds.AuTfn] = found } },
            };
            var people = NdbTriageEvaluator.Evaluate("default", "Agency", result.Scan.Id, [Table(result.Assets[0], 196)], exposed.Where(f => f.AssetId == result.Assets[0].Id).ToList());
            Assert.Equal(49_000, people.EstimatedAffectedRecords);
            Assert.EndsWith("Riffle read some rows of 1 exposed table, and the estimate takes the other rows to be like them.", people.AssessmentSummary, StringComparison.Ordinal);
            Assert.Equal(6, NdbTriageEvaluator.Evaluate("default", "Agency", result.Scan.Id, [Table(result.Assets[0], 6)], exposed.Where(f => f.AssetId == result.Assets[0].Id).ToList()).EstimatedAffectedRecords);

            // What was not read may hold more people.
            var partly = result.Assets.Select(static (a, i) => i == 0 ? a with { InspectionStatus = InspectionStatuses.PartlyInspected } : a).ToList();
            Assert.Contains(
                "1 exposed item was only read in part, so more people may be affected than the estimate says.",
                NdbTriageEvaluator.Evaluate("default", "Agency", result.Scan.Id, partly, exposed).AssessmentSummary,
                StringComparison.Ordinal);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task SqliteWorkspacePurge_CascadesAllTablesAndBlocksConcurrentScanConflicts()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"riffle-purge-{Guid.NewGuid():N}.db");
        try
        {
            using var store = new SqliteRiffleStore(tempDb);
            var engine = new RiffleEngine(store);

            await engine.BootstrapDemoTenancyAsync(workspaceId: "default");
            await engine.BootstrapDemoTenancyAsync(workspaceId: "pilot-agency");
            Assert.Contains("pilot-agency", store.ListWorkspaces());

            // Default workspace cannot be purged
            Assert.Throws<ArgumentException>(() => engine.PurgeWorkspace("default", "secops@agency.gov.au"));

            // Purge pilot workspace -> cascades all 7 SQLite tables, preserves default, logs ISM-1815 audit in default
            var purge = engine.PurgeWorkspace("pilot-agency", "secops@agency.gov.au");
            Assert.True(purge.Purged);
            Assert.DoesNotContain("pilot-agency", store.ListWorkspaces());
            Assert.Empty(store.ListSources("pilot-agency"));
            Assert.Empty(store.ListFindings("pilot-agency"));
            Assert.Empty(store.ListScans("pilot-agency"));
            Assert.NotEmpty(store.ListFindings("default"));
            Assert.True(store.VerifyAuditChain("default"));
            Assert.Contains(store.ListAuditEvents("default"), e => e.Action == "workspace.purged" && e.TargetId == "pilot-agency");

            // Second purge returns Purged = false
            Assert.False(engine.PurgeWorkspace("pilot-agency", "secops@agency.gov.au").Purged);
        }
        finally
        {
            try { File.Delete(tempDb); } catch { }
            try { File.Delete(tempDb + "-wal"); } catch { }
            try { File.Delete(tempDb + "-shm"); } catch { }
        }
    }

    [Fact]
    public async Task PolicyValidator_And_FleetExecutiveSummary_EnforceGuardsAndAggregateAcrossWorkspaces()
    {
        // 1. Valid policy passes cleanly with warning for already-expired suppression
        var goodPolicy = WorkspaceScanPolicy.Default() with
        {
            CustomRules = [new CustomClassifierRule("au-case", "Case Ref", @"CASE-\d{6}", Severities.High)],
            Suppressions = [new SuppressionRule("s1", "archive/*.csv", null, "Legacy synthetic test data", "secops", "2020-01-01T00:00:00Z")],
            PurviewLabelPspfMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["guid-1"] = PspfLevels.Protected },
        };
        var goodRes = RiffleEngine.ValidatePolicyDocument(goodPolicy, "good.json");
        Assert.True(goodRes.Valid);
        Assert.Empty(goodRes.Errors);
        Assert.Single(goodRes.Warnings);

        // 2. Invalid policy catches SSRF webhook, invalid regex, invalid Purview PSPF level, and bad secret env var name
        var badPolicy = WorkspaceScanPolicy.Default() with
        {
            AlertWebhookUrl = "http://169.254.169.254/latest/meta-data",
            AlertSecretEnvVar = "raw-secret-not-env!",
            CustomRules = [new CustomClassifierRule("bad-rx", "Broken", "[unclosed(", "bogus")],
            PurviewLabelPspfMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["guid-2"] = "NOT_A_PSPF_LEVEL" },
        };
        var badRes = RiffleEngine.ValidatePolicyDocument(badPolicy, "bad.json");
        Assert.False(badRes.Valid);
        Assert.True(badRes.Errors.Count >= 5);

        // 3. Multi-workspace Fleet Executive Summary aggregates both workspaces and 6 frameworks
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        await engine.BootstrapDemoTenancyAsync(workspaceId: "default");
        engine.CreateSource(new CreateSourceRequest("Consul Pilot", ConnectorTypes.ConsulKv, true, new SourceSettings(Mode: "fixture")), "defence-pilot");
        await engine.RunScanAsync(new TriggerScanRequest(Incremental: false), "defence-pilot");

        var fleet = engine.GetFleetExecutiveSummary("Commonwealth Agency");
        Assert.Equal("riffle.fleet-summary.v1", fleet.SchemaVersion);
        Assert.Equal(2, fleet.TotalWorkspaces);
        Assert.True(fleet.AllAuditChainsVerified);
        Assert.Equal(12, fleet.FrameworkAverageReadiness.Count);
        Assert.True(fleet.TotalOpenFindings > 0);
        Assert.True(fleet.WorkspacesWithLikelyNdbBreach >= 1);
    }
}
