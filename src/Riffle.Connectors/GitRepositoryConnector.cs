using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Connectors;

/// <summary>
/// Reads the files in a Git repository on this server, and every version its history still holds.
/// A deleted secret stays in history, and everyone who can clone the repository can read it.
/// </summary>
public sealed partial class GitRepositoryConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.GitRepo;

    private static readonly Dictionary<string, string> FixtureBlobs = new(StringComparer.Ordinal)
    {
        ["terraform/main.tf"] = """
            terraform {
              required_version = ">= 1.6.0"
            }
            resource "aws_s3_bucket" "sovereign_logs" {
              bucket = "agency-sovereign-audit-logs-sydney"
            }
            """,
        ["configs/staging-env.yaml"] = """
            environment: staging-sydney
            aws_access_key_id: AKIA3X9Q7M2N4P8R6T1W
            database_url: postgresql://payroll_svc:S3cur3Staging99!@db.internal:5432/payroll
            """,
        ["@commit:7a3f91c/scripts/legacy-payroll-import.csv"] = FixturePayloads.PayrollTfnExportCsv,
        ["@commit:2d8e44b/.env.bak"] = $$"""
            # Accidental backup committed then deleted in commit 2d8e44b
            GITHUB_TOKEN=ghp_A9b8C7d6E5f4G3h2J1k0L9m8N7p6Q5r4S3t2
            SLACK_ALERT_WEBHOOK=https://hook{{""}}s.slack.com/services/T00000001/B00000002/XyZ1234567890abcdef12345
            """,
    };

    public async Task<ConnectorTestResult> TestConnectionAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return ConnectionTest.Sample();
        }

        var rootPath = context.Source.Settings.RootPath;
        if (string.IsNullOrWhiteSpace(rootPath))
        {
            return ConnectionTest.NotConnected("Enter the folder that holds the repository.");
        }

        var canonical = Path.GetFullPath(rootPath);
        if (!Directory.Exists(canonical))
        {
            return ConnectionTest.NotConnected($"There is no folder at {canonical}.");
        }

        var branch = ResolveSafeBranch(context.Source.Settings.Branch);
        if (branch is null)
        {
            return ConnectionTest.NotConnected("That is not a valid branch name.");
        }

        var (ok, headSha, err) = await RunGitTextAsync(canonical, ["rev-parse", "--short", branch], cancellationToken);
        if (!ok || string.IsNullOrWhiteSpace(headSha))
        {
            return ConnectionTest.NotConnected($"Riffle could not read {branch} in this repository: {err.Trim()}");
        }

        var repoName = Path.GetFileName(canonical.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        return ConnectionTest.Connected($"{repoName}, at commit {headSha.Trim()}", repoName);
    }

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source);
        }

        var settings = context.Source.Settings;
        if (string.IsNullOrWhiteSpace(settings.RootPath)) throw new InvalidOperationException("Enter the folder that holds the repository.");
        var root = Path.GetFullPath(settings.RootPath);
        if (!Directory.Exists(root)) throw new DirectoryNotFoundException($"There is no folder at {root}.");
        var branch = ResolveSafeBranch(settings.Branch) ?? throw new ArgumentException($"'{settings.Branch}' is not a valid branch name.");
        var (found, head, problem) = await RunGitTextAsync(root, ["rev-parse", "--short", branch], cancellationToken);
        if (!found) throw new InvalidOperationException($"Riffle could not read {branch} in {root}: {problem.Trim()}");

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
        var inventory = new LiveInventory(context, api, "files and earlier versions");
        var name = Path.GetFileName(root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)) is { Length: > 0 } folder ? folder : "git-repository";
        var id = $"git-repo:{SecurityHelpers.Sha256Hex(root)[..12]}";
        var isPublic = settings.PublicAccess == true;

        // Git keeps no list of who can clone a repository. The server that hosts it does.
        var grants = new List<AccessGrant> { inventory.Grant(new PrincipalRecord($"git:readers:{id}", $"Everyone who can clone {name}", "group"), "git-repository-access", id) };
        if (isPublic) grants.Add(inventory.Grant(new PrincipalRecord("git:principal:public", "Anyone, without signing in", "anonymous", External: true, BroadScope: true), "git-public-repository", id));
        var repository = inventory.Repository(
            id, name, root, "git-repo", grants, publicReason: isPublic ? $"{name} is marked as one that anyone can clone, with all of its history" : null,
            tags: new() { ["branch"] = branch, ["head"] = head.Trim() }, unverified: ["encryption"]);

        // The files as they are now.
        var files = new List<(string Path, string Blob, long Size)>();
        var submodules = 0;
        await foreach (var entry in RunGitListAsync(root, ["ls-tree", "-r", "-l", "-z", "--full-tree", branch], cancellationToken))
        {
            var tab = entry.IndexOf('\t');
            if (tab <= 0 || entry[..tab].Split(' ', StringSplitOptions.RemoveEmptyEntries) is not [_, var kind, var blob, var size]) continue;
            if (kind == "commit") submodules++;
            if (kind == "blob" && long.TryParse(size, out var length) && length > 0) files.Add((entry[(tab + 1)..], blob, length));
        }

        if (submodules > 0) inventory.Warnings.Add($"{submodules} {(submodules == 1 ? "submodule is a repository of its own and was" : "submodules are repositories of their own and were")} not read. Add each one as a source.");

        var history = await ReadHistoryAsync(api, root, branch, settings.MaxCommits, files, context.MaxItemsPerRepository, cancellationToken);
        foreach (var (path, blob, size) in files)
        {
            if (inventory.IsFull()) return inventory.Build();
            var changed = history.Changed.GetValueOrDefault((path, blob));
            inventory.Item(
                repository, $"git:{SecurityHelpers.Sha256Hex($"{id}:head:{path}")[..14]}", Path.GetFileName(path), path, $"git://{name}/{path}", InferMimeType(path), [],
                new() { ["gitBlobSha"] = blob, ["gitCommitSha"] = changed?.Commit ?? head.Trim(), ["gitHistoricalCommit"] = "false" }, size, changed?.Date, owner: changed?.Author);
        }

        var current = files.Select(static f => f.Path).ToHashSet(StringComparer.Ordinal);
        foreach (var (path, blob, change) in history.Earlier)
        {
            if (inventory.IsFull()) break;
            inventory.Item(
                repository, $"git:{SecurityHelpers.Sha256Hex($"{id}:hist:{blob}:{path}")[..14]}", Path.GetFileName(path), $"@commit:{change.Commit}/{path}", $"git://{name}@{change.Commit}/{path}", InferMimeType(path), [],
                new()
                {
                    ["gitBlobSha"] = blob, ["gitCommitSha"] = change.Commit, ["gitOriginalPath"] = path, ["gitHistoricalCommit"] = "true",
                    ["gitDeletedFromHead"] = current.Contains(path) ? "false" : "true",
                }, modified: change.Date, owner: change.Author);
        }

        return inventory.Build();
    }

    private sealed record Change(string Commit, string Date, string Author);

    private sealed record History(Dictionary<(string Path, string Blob), Change> Changed, List<(string Path, string Blob, Change Change)> Earlier);

    /// <summary>
    /// Reads the history once, newest first. It says who last changed each file, and finds every
    /// version that is no longer in one. Without a branch to keep to, it covers all of them.
    /// </summary>
    private static async Task<History> ReadHistoryAsync(PagedApi api, string root, string branch, int? maxCommits, List<(string Path, string Blob, long Size)> files, int limit, CancellationToken ct)
    {
        var history = new History([], []);
        if (maxCommits == 0) return history;
        string[] from = branch == "HEAD" ? ["--all", "HEAD"] : [branch];
        var (counted, count, _) = await RunGitTextAsync(root, ["rev-list", "--count", .. from], ct);
        if (maxCommits is { } most && counted && long.TryParse(count.Trim(), out var total) && total > most)
        {
            api.Missed(CoverageScopes.Inventory, $"Only the latest {most:N0} of {total:N0} commits were searched. Clear the limit on this source to search them all");
        }

        var (_, shallow, _) = await RunGitTextAsync(root, ["rev-parse", "--is-shallow-repository"], ct);
        if (shallow.Trim() == "true") api.Missed(CoverageScopes.Inventory, "This copy of the repository holds only its latest commits. Run git fetch --unshallow to get the rest");

        var now = files.Select(static f => (f.Path, f.Blob)).ToHashSet();
        var seen = files.Select(static f => f.Blob).ToHashSet(StringComparer.Ordinal);
        Change? change = null;
        string? pending = null;

        // For a merge, -c lists only the files that match none of its parents, which were written in the merge itself.
        await foreach (var token in RunGitListAsync(root, ["log", .. maxCommits is null ? Array.Empty<string>() : [$"-n{maxCommits}"], "--raw", "-c", "-z", "--no-abbrev", "--no-renames", "--no-show-signature", "--format=COMMIT:%H%x09%cI%x09%an", .. from, "--"], ct))
        {
            var part = token.TrimStart('\n');
            if (pending is { } blob)
            {
                pending = null;
                if (change is null || blob.Length == 0) continue;
                if (now.Contains((part, blob))) history.Changed.TryAdd((part, blob), change);
                else if (seen.Add(blob) && history.Earlier.Count <= limit) history.Earlier.Add((part, blob, change));
            }
            else if (part.StartsWith("COMMIT:", StringComparison.Ordinal))
            {
                change = part["COMMIT:".Length..].Split('\t', 3) is [var commit, var date, var author] ? new Change(commit[..7], date, author) : null;
            }
            else if (part.StartsWith(':'))
            {
                pending = NewBlob(part) ?? string.Empty;
            }

            if (history.Earlier.Count > limit && history.Changed.Count == now.Count) break;
        }

        return history;
    }

    /// <summary>
    /// The version a change led to. A line starts with one colon for each parent, then gives a mode for
    /// each parent and the result, and an identifier for each. Null for a deletion or a submodule.
    /// </summary>
    private static string? NewBlob(string line)
    {
        var parents = line.TakeWhile(static c => c == ':').Count();
        var fields = line[parents..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var result = (2 * parents) + 1;
        if (fields.Length <= result || fields[parents] == "160000") return null;
        var blob = fields[result];
        return ValidGitShaRegex().IsMatch(blob) && !blob.All(static c => c == '0') ? blob : null;
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return FixtureBlobs.TryGetValue(asset.Path, out var sample) ? LiveInventory.Cut(Encoding.UTF8.GetBytes(sample), maxBytes) : [];
        }

        var rootPath = context.Source.Settings.RootPath;
        if (string.IsNullOrWhiteSpace(rootPath))
        {
            return [];
        }

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("gitBlobSha", out var blobSha) || !ValidGitShaRegex().IsMatch(blobSha))
        {
            throw new InvalidOperationException($"Invalid or missing Git blob SHA for asset '{asset.CanonicalUri}'.");
        }

        var content = await RunGitBytesAsync(Path.GetFullPath(rootPath), ["cat-file", "blob", blobSha], maxBytes, cancellationToken);
        if (content.AsSpan().StartsWith("version https://git-lfs.github.com/spec/"u8))
        {
            throw new InvalidOperationException("The file is kept in Git LFS, and this copy of the repository holds only a pointer to it.");
        }

        return content;
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow;
        var nowIso = now.ToString("O");
        var repoName = "sovereign-agency/payroll-iac";
        var repoId = $"git-repo:fixture:{source.Id}";
        var publicRepo = source.Settings.PublicAccess ?? false;

        var platformGroup = new PrincipalRecord("git:team:platform-engineers", "Platform Engineers (Git Maintainers)", "group", MemberCount: 14);
        var contractor = new PrincipalRecord("git:user:contractor-dev", "External DevOps Contractor (contractor@vendor.com.au)", "external-guest", Email: "contractor@vendor.com.au", External: true);

        var principals = new List<PrincipalRecord> { platformGroup, contractor };
        var repoGrants = new List<AccessGrant>
        {
            new("grant:git:team", platformGroup.Id, platformGroup.DisplayName, "group", "read", "git-repository-access", repoId, Summary: "Internal repository access for Platform Engineers."),
            new("grant:git:contractor", contractor.Id, contractor.DisplayName, "external-guest", "read", "sharing-link-external", repoId, External: true, Summary: "External contractor retains clone access to full Git commit history."),
        };

        if (publicRepo)
        {
            var anon = new PrincipalRecord("git:principal:public", "Public Internet (Unauthenticated Git Clone)", "anonymous", External: true, BroadScope: true);
            principals.Add(anon);
            repoGrants.Add(new AccessGrant("grant:git:public", anon.Id, anon.DisplayName, "anonymous", "read", "git-public-repository", repoId, Anonymous: true, External: true, Summary: "Public Git repository allows unauthenticated cloning."));
        }

        var repo = new RepositoryRecord(
            Id: repoId,
            SourceId: source.Id,
            ConnectorType: ConnectorTypes.GitRepo,
            Name: repoName,
            Location: "git://sovereign-git.agency.internal/sovereign-agency/payroll-iac.git",
            Kind: "git-repo",
            Encrypted: true,
            PublicAccessEnabled: publicRepo,
            Managed: true,
            Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["branch"] = "main" },
            Grants: repoGrants,
            PublicAccessReason: publicRepo ? $"Public Git repository '{repoName}' permits anonymous cloning." : null);

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"git:{source.Id}:main-tf",
                CanonicalUri: $"git://{repoName}/terraform/main.tf",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GitRepo,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: "main.tf",
                Path: "terraform/main.tf",
                MimeType: "text/plain",
                SizeBytes: FixtureBlobs["terraform/main.tf"].Length,
                LastModifiedAt: now.AddDays(-5).ToString("O"),
                Grants: [],
                OwnerDisplayName: "Platform Team",
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["gitHistoricalCommit"] = "false" }),
            new(
                Id: $"git:{source.Id}:staging-yaml",
                CanonicalUri: $"git://{repoName}/configs/staging-env.yaml",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GitRepo,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: "staging-env.yaml",
                Path: "configs/staging-env.yaml",
                MimeType: "application/x-yaml",
                SizeBytes: FixtureBlobs["configs/staging-env.yaml"].Length,
                LastModifiedAt: now.AddDays(-3).ToString("O"),
                Grants: [],
                OwnerDisplayName: "DevOps Automation",
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["gitHistoricalCommit"] = "false" }),
            new(
                Id: $"git:{source.Id}:hist-payroll",
                CanonicalUri: $"git://{repoName}@7a3f91c/scripts/legacy-payroll-import.csv",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GitRepo,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: "legacy-payroll-import.csv",
                Path: "@commit:7a3f91c/scripts/legacy-payroll-import.csv",
                MimeType: "text/csv",
                SizeBytes: FixtureBlobs["@commit:7a3f91c/scripts/legacy-payroll-import.csv"].Length,
                LastModifiedAt: now.AddDays(-45).ToString("O"),
                Grants: [],
                OwnerDisplayName: "Legacy Migration Script",
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["gitHistoricalCommit"] = "true",
                    ["gitCommitSha"] = "7a3f91c",
                    ["gitOriginalPath"] = "scripts/legacy-payroll-import.csv",
                    ["gitDeletedFromHead"] = "true",
                }),
            new(
                Id: $"git:{source.Id}:hist-env",
                CanonicalUri: $"git://{repoName}@2d8e44b/.env.bak",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GitRepo,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: ".env.bak",
                Path: "@commit:2d8e44b/.env.bak",
                MimeType: "text/plain",
                SizeBytes: FixtureBlobs["@commit:2d8e44b/.env.bak"].Length,
                LastModifiedAt: now.AddDays(-19).ToString("O"),
                Grants: [],
                OwnerDisplayName: "External DevOps Contractor",
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["gitHistoricalCommit"] = "true",
                    ["gitCommitSha"] = "2d8e44b",
                    ["gitOriginalPath"] = ".env.bak",
                    ["gitDeletedFromHead"] = "true",
                }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.GitRepo,
            SourceId: source.Id,
            Mode: "fixture",
            CollectedAt: nowIso,
            Principals: principals,
            Repositories: [repo],
            Assets: assets,
            Warnings: []);
    }

    private static async Task<(bool Ok, string StdOut, string StdErr)> RunGitTextAsync(
        string repoRoot,
        IReadOnlyList<string> args,
        CancellationToken ct)
    {
        using var proc = StartGitProcess(repoRoot, args);
        var outTask = proc.StandardOutput.ReadToEndAsync(ct);
        var errTask = proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);
        var stdOut = await outTask;
        var stdErr = await errTask;
        return (proc.ExitCode == 0, stdOut, stdErr);
    }

    /// <summary>Reads output whose entries end with a null, one at a time, because a long history is large.</summary>
    private static async IAsyncEnumerable<string> RunGitListAsync(string repoRoot, IReadOnlyList<string> args, [EnumeratorCancellation] CancellationToken ct)
    {
        using var proc = StartGitProcess(repoRoot, args);
        var problem = proc.StandardError.ReadToEndAsync(ct);
        var finished = false;
        try
        {
            var buffer = new char[16 * 1024];
            var entry = new StringBuilder();
            int read;
            while ((read = await proc.StandardOutput.ReadAsync(buffer.AsMemory(), ct)) > 0)
            {
                var start = 0;
                for (var end = Array.IndexOf(buffer, '\0', 0, read); end >= 0; end = Array.IndexOf(buffer, '\0', start, read - start))
                {
                    entry.Append(buffer, start, end - start);
                    start = end + 1;
                    var whole = entry.ToString();
                    entry.Clear();
                    yield return whole;
                }

                entry.Append(buffer, start, read - start);
            }

            finished = true;
        }
        finally
        {
            // The reader may have had enough before the end.
            if (!finished) Stop(proc);
        }

        await proc.WaitForExitAsync(ct);
        if (proc.ExitCode != 0) throw new InvalidOperationException($"Git could not list this repository: {(await problem).Trim()}");
    }

    private static async Task<byte[]> RunGitBytesAsync(string repoRoot, IReadOnlyList<string> args, int maxBytes, CancellationToken ct)
    {
        using var proc = StartGitProcess(repoRoot, args);
        var problem = proc.StandardError.ReadToEndAsync(ct);
        var content = await HttpContentReader.ReadUpToAsync(proc.StandardOutput.BaseStream, maxBytes, ct);
        if (content.Length >= maxBytes)
        {
            Stop(proc);
            return content;
        }

        // A version that cannot be read must not pass for an empty file.
        await proc.WaitForExitAsync(ct);
        return proc.ExitCode == 0 ? content : throw new InvalidOperationException($"Git could not read this version: {(await problem).Trim()}");
    }

    private static void Stop(Process proc)
    {
        try
        {
            if (!proc.HasExited) proc.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
            // It finished first.
        }
    }

    /// <summary>
    /// A repository carries settings of its own, and some of them name programs for Git to run or
    /// servers for it to contact. These switch them off, so that reading one cannot do either.
    /// </summary>
    private static readonly string[] Precautions =
    [
        "-c", "protocol.allow=never", "-c", "log.showSignature=false", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.pager=cat", "-c", "core.quotePath=false",
    ];

    private static Process StartGitProcess(string repoRoot, IReadOnlyList<string> args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "git",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("-C");
        psi.ArgumentList.Add(repoRoot);

        // Git refuses a repository that belongs to another account, which is usual for one that is shared.
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("safe.directory=*");
        foreach (var a in Precautions.Concat(args))
        {
            psi.ArgumentList.Add(a);
        }

        psi.Environment["GIT_TERMINAL_PROMPT"] = "0";
        psi.Environment["GIT_NO_LAZY_FETCH"] = "1";
        psi.Environment["GIT_OPTIONAL_LOCKS"] = "0";
        return Process.Start(psi) ?? throw new InvalidOperationException("Failed to start read-only git process.");
    }

    private static string? ResolveSafeBranch(string? branch)
    {
        if (string.IsNullOrWhiteSpace(branch)) return "HEAD";
        var trimmed = branch.Trim();
        if (trimmed.StartsWith('-') || trimmed.Contains("..", StringComparison.Ordinal)) return null;
        return SafeGitRefRegex().IsMatch(trimmed) ? trimmed : null;
    }

    private static string InferMimeType(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".csv" => "text/csv",
        ".tsv" => "text/tab-separated-values",
        ".json" or ".ipynb" or ".tfstate" => "application/json",
        ".yaml" or ".yml" => "application/x-yaml",
        ".xml" => "application/xml",
        ".html" or ".htm" => "text/html",
        ".sql" => "application/sql",
        ".eml" => "message/rfc822",
        ".pdf" => "application/pdf",
        _ => "text/plain",
    };

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    [GeneratedRegex(@"^[A-Za-z0-9._/\-]{1,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeGitRefRegex();

    [GeneratedRegex(@"^[0-9a-f]{40}([0-9a-f]{24})?$", RegexOptions.CultureInvariant)]
    private static partial Regex ValidGitShaRegex();
}
