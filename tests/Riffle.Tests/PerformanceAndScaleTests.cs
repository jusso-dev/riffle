using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class PerformanceAndScaleTests
{
    [Fact]
    public async Task Engine_Scans250MixedFilesQuicklyWithZeroBenignFalsePositivesAndFullCacheHitOnRescan()
    {
        var rootDir = Path.Combine(Path.GetTempPath(), $"riffle-scale-{Guid.NewGuid():N}");
        Directory.CreateDirectory(rootDir);
        try
        {
            var sensitiveDir = Path.Combine(rootDir, "sensitive");
            var benignDir = Path.Combine(rootDir, "benign");
            var mediaDir = Path.Combine(rootDir, "media");
            Directory.CreateDirectory(sensitiveDir);
            Directory.CreateDirectory(benignDir);
            Directory.CreateDirectory(mediaDir);

            // 80 sensitive CSV/text files + 20 zipped bundles = 100 sensitive files
            for (var i = 0; i < 80; i++)
            {
                var content = i % 2 == 0
                    ? $"employee_id,tfn,ihi\nEMP-{i},123 456 782,8003 6012 3456 7894\n"
                    : $"PROTECTED // CABINET\nApplicant {i} Medicare: 2428 77910 1\n";
                await File.WriteAllTextAsync(Path.Combine(sensitiveDir, $"record-{i:000}.csv"), content);
            }

            for (var i = 0; i < 20; i++)
            {
                var zipPath = Path.Combine(sensitiveDir, $"bundle-{i:000}.zip");
                using var fs = File.Create(zipPath);
                using var zip = new ZipArchive(fs, ZipArchiveMode.Create);
                var entry = zip.CreateEntry("payroll.csv");
                using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
                writer.Write($"emp,tfn\nEMP-{i},865 414 088\n");
            }

            // 100 benign prose/code files (MUST produce zero sensitive hits!)
            for (var i = 0; i < 100; i++)
            {
                var benign = $"Official documentation page #{i}.\nThis protected route enforces TLS 1.3.\nOrder reference: 865414088.\n";
                await File.WriteAllTextAsync(Path.Combine(benignDir, $"doc-{i:000}.md"), benign);
            }

            // 50 opaque PNG binaries (MUST be fast-skipped!)
            var pngStub = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D };
            for (var i = 0; i < 50; i++)
            {
                await File.WriteAllBytesAsync(Path.Combine(mediaDir, $"img-{i:000}.png"), pngStub);
            }

            using var store = new InMemoryRiffleStore();
            var engine = new RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest("Scale Dir", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: rootDir)));

            var sw = Stopwatch.StartNew();
            var first = await engine.RunScanAsync(new TriggerScanRequest(Incremental: true));
            sw.Stop();

            Assert.Equal(250, first.Scan.AssetsScanned);
            Assert.Equal(100, first.Scan.SensitiveAssetsFound);
            Assert.Equal(250, first.Scan.FreshlyClassified);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(15), $"250-file scan took {sw.Elapsed.TotalMilliseconds:F0} ms");

            // Confirm zero false positives across all 150 benign + PNG files
            var nonSensitive = first.Assets.Where(a => !a.Path.StartsWith("sensitive/", StringComparison.Ordinal)).ToList();
            Assert.Equal(150, nonSensitive.Count);
            Assert.All(nonSensitive, a => Assert.False(a.IsSensitive));

            // Confirm 100% cache hit rate on immediate incremental rescan
            var second = await engine.RunScanAsync(new TriggerScanRequest(Incremental: true));
            Assert.Equal(250, second.Scan.CacheHits);
            Assert.Equal(0, second.Scan.FreshlyClassified);
        }
        finally
        {
            Directory.Delete(rootDir, recursive: true);
        }
    }

    [Fact]
    public async Task StreamClassifier_ScansTwoMegabyteCsvInBoundedChunks()
    {
        var sb = new StringBuilder(2 * 1024 * 1024 + 4096);
        sb.AppendLine("record_id,tfn,medicare,notes");
        sb.AppendLine("REC-START,123 456 782,NONE,Start boundary marker");

        const string filler = "REC-PAD,NONE,NONE,Routine operational telemetry entry with no sensitive personal identifiers present anywhere in this column.\n";
        while (sb.Length < 1024 * 1024)
        {
            sb.Append(filler);
        }

        sb.AppendLine("REC-MID,865 414 088,2428 77910 1,Middle chunk marker");

        while (sb.Length < 2 * 1024 * 1024)
        {
            sb.Append(filler);
        }

        sb.AppendLine("REC-END,NONE,6000 00006 1,End boundary marker");

        var payload = Encoding.UTF8.GetBytes(sb.ToString());
        await using var ms = new MemoryStream(payload, writable: false);

        var result = await StreamClassifier.ClassifyStreamAsync(
            ms,
            "two-megabyte-export.csv",
            "text/csv",
            new StreamClassifyOptions(ChunkBytes: 64 * 1024, OverlapBytes: 2048, MaxTotalBytes: 3 * 1024 * 1024));

        Assert.False(result.Truncated);
        Assert.Equal(payload.Length, result.BytesInspected);
        Assert.Contains(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuMedicare, result.UniqueRuleIds);
        Assert.Equal(2, result.Hits.Count(h => h.RuleId == ClassifierRuleIds.AuTfn));
        Assert.Equal(2, result.Hits.Count(h => h.RuleId == ClassifierRuleIds.AuMedicare));
    }

    [Fact]
    public async Task SqliteStore_HandlesConcurrentMultiTenantScansWithZeroCrossTenantLeakageAndValidAuditChains()
    {
        var rootDir = Path.Combine(Path.GetTempPath(), $"riffle-mt-{Guid.NewGuid():N}");
        var dbPath = Path.Combine(rootDir, "shared-sovereign.db");
        Directory.CreateDirectory(rootDir);
        try
        {
            var tenants = new (string WorkspaceId, string FileName, string Content, string ExpectedRule)[]
            {
                ("agency-alpha", "alpha.txt", "Employee TFN: 123 456 782", ClassifierRuleIds.AuTfn),
                ("agency-beta", "beta.txt", "Citizen Medicare: 2428 77910 1", ClassifierRuleIds.AuMedicare),
                ("defence-gamma", "gamma.txt", "DVA Gold Card File Number: NX123456", ClassifierRuleIds.AuDva),
                ("health-delta", "delta.txt", "Superannuation Fund USI: 51824753556001", ClassifierRuleIds.AuSuperUsi),
            };

            using var store = new SqliteRiffleStore(dbPath);
            var engine = new RiffleEngine(store);

            foreach (var tenant in tenants)
            {
                var dir = Path.Combine(rootDir, tenant.WorkspaceId);
                Directory.CreateDirectory(dir);
                await File.WriteAllTextAsync(Path.Combine(dir, tenant.FileName), tenant.Content);
                engine.CreateSource(
                    new CreateSourceRequest($"Source {tenant.WorkspaceId}", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: dir)),
                    tenant.WorkspaceId);
            }

            // Execute all 4 tenant scans concurrently against the shared SQLite WAL database
            var results = await Task.WhenAll(tenants.Select(t => engine.RunScanAsync(new TriggerScanRequest(Incremental: false), t.WorkspaceId)));
            Assert.Equal(4, results.Length);

            foreach (var tenant in tenants)
            {
                var findings = store.ListFindings(tenant.WorkspaceId);
                Assert.Single(findings);
                Assert.Contains(tenant.ExpectedRule, findings[0].DataClasses);

                // Verify zero cross-tenant leakage from sibling workspaces
                foreach (var sibling in tenants.Where(s => s.WorkspaceId != tenant.WorkspaceId))
                {
                    Assert.DoesNotContain(sibling.ExpectedRule, findings[0].DataClasses);
                }

                // Verify each tenant's SHA-256 ISM-1815 audit chain remained intact under concurrency
                var audit = engine.GetAuditLog(tenant.WorkspaceId, 50);
                Assert.True(audit.ChainVerified);
                Assert.Contains(audit.Events, e => e.Action == "scan.completed");
            }
        }
        finally
        {
            if (Directory.Exists(rootDir)) Directory.Delete(rootDir, recursive: true);
        }
    }

    [Fact]
    public async Task Engine_Scans120MultiFormatEnterpriseFilesQuicklyWithZeroFalsePositives()
    {
        var rootDir = Path.Combine(Path.GetTempPath(), $"riffle-multifmt-{Guid.NewGuid():N}");
        Directory.CreateDirectory(rootDir);
        try
        {
            var sensDir = Path.Combine(rootDir, "sensitive");
            var cleanDir = Path.Combine(rootDir, "clean");
            Directory.CreateDirectory(sensDir);
            Directory.CreateDirectory(cleanDir);

            // 60 sensitive files across 10 enterprise formats: web.config, .ppk, .tfstate, .ipynb, K8s Secret .yaml, .sql, .eml, .jsonl, .csv, .zip
            var tfnB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("123 456 782"));
            for (var i = 0; i < 6; i++)
            {
                await File.WriteAllTextAsync(
                    Path.Combine(sensDir, $"web-{i}.config"),
                    $"""<configuration><connectionStrings><add name="HrDb" connectionString="Server=sql{i}.internal;User Id=svc;Password=S3cur3Prod99!;" /></connectionStrings></configuration>""");

                await File.WriteAllTextAsync(
                    Path.Combine(sensDir, $"bastion-{i}.ppk"),
                    "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPublic-Lines: 1\nAAAAC3NzaC1lZDI1NTE5\nPrivate-Lines: 1\nAAAAIEp1c3RBVGVzdFN5bnRoZXRpYw==\n");

                await File.WriteAllTextAsync(
                    Path.Combine(sensDir, $"prod-{i}.tfstate"),
                    """{"version":4,"resources":[{"instances":[{"attributes":{"backup_key":"AKIA3X9Q7M2N4P8R6T1W"}}]}]}""");

                await File.WriteAllTextAsync(
                    Path.Combine(sensDir, $"nb-{i}.ipynb"),
                    """{"nbformat":4,"cells":[{"cell_type":"code","source":["print('ok')"],"outputs":[{"output_type":"display_data","data":{"text/plain":["ndis_participant_id: 430 829 145\n"]}}]}]}""");

                await File.WriteAllTextAsync(
                    Path.Combine(sensDir, $"k8s-secret-{i}.yaml"),
                    $"apiVersion: v1\nkind: Secret\nmetadata:\n  name: sec-{i}\ndata:\n  employee_tfn: {tfnB64}\n");

                await File.WriteAllTextAsync(
                    Path.Combine(sensDir, $"dump-{i}.sql"),
                    "INSERT INTO staff (order_id, tfn, super_usi) VALUES (865414088, '123 456 782', 'STA0100AU');\n");

                await File.WriteAllTextAsync(
                    Path.Combine(sensDir, $"board-{i}.eml"),
                    "From: board@agency.gov.au\nSubject: Directors\n\nABRS Director Identification Number: 036 123 456 789 012\n");

                await File.WriteAllTextAsync(
                    Path.Combine(sensDir, $"events-{i}.jsonl"),
                    """{"event":"intake","medicare_number":"2428 77910 1"}""" + "\n");

                await File.WriteAllTextAsync(
                    Path.Combine(sensDir, $"payroll-{i}.csv"),
                    "emp,tfn,bsb,account\nE1,865 414 088,062-000,10482931\n");

                var zipPath = Path.Combine(sensDir, $"archive-{i}.zip");
                using var fs = File.Create(zipPath);
                using var zip = new ZipArchive(fs, ZipArchiveMode.Create);
                var entry = zip.CreateEntry("notes.txt");
                using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
                writer.Write("DVA Gold Card File Number: NX123456\n");
            }

            // 60 benign enterprise files across .cs, .yaml ConfigMap, .csv, .md, .json, .xml
            for (var i = 0; i < 10; i++)
            {
                await File.WriteAllTextAsync(Path.Combine(cleanDir, $"Svc{i}.cs"), "public class Svc { protected override string ToString() => \"AKIAIOSFODNN7EXAMPLE\"; }\n");
                await File.WriteAllTextAsync(Path.Combine(cleanDir, $"cm-{i}.yaml"), "apiVersion: v1\nkind: ConfigMap\ndata:\n  order_id: \"123456782\"\n");
                await File.WriteAllTextAsync(Path.Combine(cleanDir, $"orders-{i}.csv"), "order_id,sku,phone\n123456782,NSW-12345678,0412 345 678\n");
                await File.WriteAllTextAsync(Path.Combine(cleanDir, $"doc-{i}.md"), "# Official Release Notes\nProtected branch rules for director of engineering.\n");
                await File.WriteAllTextAsync(Path.Combine(cleanDir, $"cfg-{i}.json"), """{"region":"ap-southeast-2","epoch_ms":1735113600000,"pi":3.141592653589793}""");
                await File.WriteAllTextAsync(Path.Combine(cleanDir, $"clean-{i}.xml"), """<settings><add key="Region" value="ap-southeast-2" /><add key="OrderId" value="865414088" /></settings>""");
            }

            using var store = new InMemoryRiffleStore();
            var engine = new RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest("Multi-Format Enterprise Dir", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: rootDir)));

            var sw = Stopwatch.StartNew();
            var res = await engine.RunScanAsync(new TriggerScanRequest(Incremental: false));
            sw.Stop();

            Assert.Equal(120, res.Scan.AssetsScanned);
            Assert.Equal(60, res.Scan.SensitiveAssetsFound);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(15), $"120-file multi-format scan took {sw.Elapsed.TotalMilliseconds:F0} ms");

            var cleanAssets = res.Assets.Where(a => a.Path.StartsWith("clean/", StringComparison.Ordinal)).ToList();
            Assert.Equal(60, cleanAssets.Count);
            Assert.All(cleanAssets, a => Assert.False(a.IsSensitive, $"False positive in {a.Path}: {string.Join(", ", a.Classification.UniqueRuleIds)}"));
        }
        finally
        {
            if (Directory.Exists(rootDir)) Directory.Delete(rootDir, recursive: true);
        }
    }

    [Fact]
    public async Task SqliteStore_SustainsEightWorkspaceMixedReadWriteConcurrencyWithFleetSummaryAndIntactAuditChains()
    {
        var rootDir = Path.Combine(Path.GetTempPath(), $"riffle-wal8-{Guid.NewGuid():N}");
        var dbPath = Path.Combine(rootDir, "fleet-wal8.db");
        Directory.CreateDirectory(rootDir);
        try
        {
            using var store = new SqliteRiffleStore(dbPath);
            var engine = new RiffleEngine(store);

            var workspaces = Enumerable.Range(1, 8).Select(i => $"agency-ws-{i:00}").ToArray();
            foreach (var ws in workspaces)
            {
                var dir = Path.Combine(rootDir, ws);
                Directory.CreateDirectory(dir);
                await File.WriteAllTextAsync(Path.Combine(dir, $"{ws}.txt"), $"Workspace {ws} Employee TFN: 123 456 782\n");
                engine.CreateSource(
                    new CreateSourceRequest($"Local {ws}", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: dir)),
                    ws);
            }

            // Launch 8 concurrent workspace scans + concurrent policy updates + Fleet Executive Summary reads simultaneously
            var scanTasks = workspaces.Select(ws => Task.Run(() => engine.RunScanAsync(new TriggerScanRequest(Incremental: false), ws))).ToArray();
            var policyTasks = workspaces.Take(4).Select((ws, idx) => Task.Run(() =>
            {
                engine.SavePolicy(WorkspaceScanPolicy.Default() with { StaleThresholdDays = 90 + idx * 15 }, ws);
            })).ToArray();
            var readerTasks = Enumerable.Range(0, 6).Select(_ => Task.Run(() =>
            {
                var fleet = engine.GetFleetExecutiveSummary("Commonwealth Fleet");
                Assert.True(fleet.TotalWorkspaces >= 1);
            })).ToArray();

            await Task.WhenAll(scanTasks.Cast<Task>().Concat(policyTasks).Concat(readerTasks));

            var finalFleet = engine.GetFleetExecutiveSummary("Commonwealth Fleet");
            Assert.True(finalFleet.TotalWorkspaces >= 8);
            Assert.True(finalFleet.AllAuditChainsVerified);

            foreach (var ws in workspaces)
            {
                var audit = engine.GetAuditLog(ws, 100);
                Assert.True(audit.ChainVerified, $"Audit hash chain broken in workspace '{ws}'");
                Assert.Single(store.ListFindings(ws));
            }
        }
        finally
        {
            if (Directory.Exists(rootDir)) Directory.Delete(rootDir, recursive: true);
        }
    }

    [Fact]
    public async Task RiffleEngine_ScansFiveHundredMixedFormatFilesWithZeroFalsePositivesAndFullIncrementalCacheReuse()
    {
        var rootDir = Path.Combine(Path.GetTempPath(), $"riffle-scale500-{Guid.NewGuid():N}");
        var sensDir = Path.Combine(rootDir, "sensitive");
        var cleanDir = Path.Combine(rootDir, "clean");
        Directory.CreateDirectory(sensDir);
        Directory.CreateDirectory(cleanDir);

        try
        {
            // Create 250 sensitive files across 8 distinct formats + 250 benign files with tricky numeric/comment traps
            for (var i = 0; i < 250; i++)
            {
                var mod = i % 8;
                switch (mod)
                {
                    case 0:
                        await File.WriteAllTextAsync(Path.Combine(sensDir, $"s_{i:000}.csv"),
                            $"Order ID,Employee TFN,Notes\n865 414 088,123 456 782,Batch {i}\n");
                        await File.WriteAllTextAsync(Path.Combine(cleanDir, $"c_{i:000}.csv"),
                            $"Order ID,Quantity,Status\n865 414 088,{i + 1},Dispatched\n");
                        break;
                    case 1:
                        await File.WriteAllTextAsync(Path.Combine(sensDir, $"s_{i:000}.json"),
                            $"{{\"orderId\":\"865 414 088\",\"medicareNumber\":\"2428 77910 1\",\"seq\":{i}}}");
                        await File.WriteAllTextAsync(Path.Combine(cleanDir, $"c_{i:000}.json"),
                            $"{{\"orderId\":\"865 414 088\",\"release\":\"v2.{i}.0\",\"status\":\"official\"}}");
                        break;
                    case 2:
                        await File.WriteAllTextAsync(Path.Combine(sensDir, $"s_{i:000}.env"),
                            $"ORDER_ID=865 414 088\nBUILDKITE_TOKEN=bkua" + $"_a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d{i % 100:00}\n");
                        await File.WriteAllTextAsync(Path.Combine(cleanDir, $"c_{i:000}.env"),
                            $"APP_ENV=production\nLOG_LEVEL=info\nORDER_ID=865 414 088\nBATCH={i}\n");
                        break;
                    case 3:
                        await File.WriteAllTextAsync(Path.Combine(sensDir, $"s_{i:000}.yaml"),
                            $"service: portal-{i}\nansible_ssh_pass: 'R9!tY#5vB2@kP8wN'\n");
                        await File.WriteAllTextAsync(Path.Combine(cleanDir, $"c_{i:000}.yaml"),
                            $"service: portal-{i}\nansible_ssh_pass: '{{{{ vault_ssh_pass }}}}'\nreplicas: 3\n");
                        break;
                    case 4:
                        await File.WriteAllTextAsync(Path.Combine(sensDir, $"s_{i:000}.xml"),
                            $"<?xml version='1.1' encoding='UTF-8'?><job><cmd><![CDATA[Employee TFN: 123 456 782\nSeq={i}]]></cmd></job>");
                        await File.WriteAllTextAsync(Path.Combine(cleanDir, $"c_{i:000}.xml"),
                            $"<?xml version='1.1' encoding='UTF-8'?><job><desc>Protected route health check #{i}</desc></job>");
                        break;
                    case 5:
                        await File.WriteAllTextAsync(Path.Combine(sensDir, $"s_{i:000}.sql"),
                            $"INSERT INTO payroll (order_id, tfn) VALUES (865414088, '123 456 782'); -- batch {i}\n");
                        await File.WriteAllTextAsync(Path.Combine(cleanDir, $"c_{i:000}.sql"),
                            $"SELECT count(*) FROM metrics WHERE batch_id = {i} AND status = 'official';\n");
                        break;
                    case 6:
                        await File.WriteAllTextAsync(Path.Combine(sensDir, $"s_{i:000}.log"),
                            $"2026-12-26T01:00:00Z GET /api?order_id=865%20414%20088&employee_tfn=123%20456%20782&seq={i} HTTP/1.1 200\n");
                        await File.WriteAllTextAsync(Path.Combine(cleanDir, $"c_{i:000}.log"),
                            $"2026-12-26T01:00:00Z GET /healthz?request_id=865414088&seq={i} HTTP/1.1 200\n");
                        break;
                    default:
                        await File.WriteAllTextAsync(Path.Combine(sensDir, $"s_{i:000}.md"),
                            $"# Brief {i}\n\nPROTECTED // CABINET\nBSB: 062-000 Account Number: 10482931\n");
                        await File.WriteAllTextAsync(Path.Combine(cleanDir, $"c_{i:000}.md"),
                            $"# Public Handbook {i}\n\nWelcome to our official documentation covering protected TLS routes.\n");
                        break;
                }
            }

            using var store = new InMemoryRiffleStore();
            var engine = new RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "500-File Mixed Benchmark",
                ConnectorTypes.LocalFs,
                true,
                new SourceSettings(Mode: "local", RootPath: rootDir)));

            var swFull = Stopwatch.StartNew();
            var fullScan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            swFull.Stop();

            Assert.Equal(500, fullScan.Scan.AssetsScanned);
            Assert.Equal(250, fullScan.Scan.SensitiveAssetsFound);
            Assert.True(swFull.Elapsed < TimeSpan.FromSeconds(20), $"500-file mixed scan took {swFull.Elapsed.TotalMilliseconds:F0} ms");

            var cleanAssets = fullScan.Assets.Where(a => a.Path.StartsWith("clean/", StringComparison.Ordinal)).ToList();
            Assert.Equal(250, cleanAssets.Count);
            Assert.All(cleanAssets, a => Assert.False(a.IsSensitive, $"False positive in {a.Path}: {string.Join(", ", a.Classification.UniqueRuleIds)}"));

            // Incremental 2nd scan must achieve 100% classification cache hit rate (500/500)!
            var swInc = Stopwatch.StartNew();
            var incScan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: true));
            swInc.Stop();

            Assert.Equal(500, incScan.Scan.AssetsScanned);
            Assert.Equal(500, incScan.Scan.CacheHits);
            Assert.Equal(0, incScan.Scan.FreshlyClassified);
            Assert.Equal(250, incScan.Scan.SensitiveAssetsFound);
            Assert.True(swInc.Elapsed < TimeSpan.FromSeconds(10), $"500-file incremental scan took {swInc.Elapsed.TotalMilliseconds:F0} ms");
        }
        finally
        {
            if (Directory.Exists(rootDir)) Directory.Delete(rootDir, recursive: true);
        }
    }
}
