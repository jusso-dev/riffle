using System.Text.Json;
using Riffle.Core;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Connectors;

/// <summary>
/// Strictly read-only local filesystem connector with canonical root confinement,
/// symlink traversal/loop protection, POSIX UnixFileMode world-readable detection,
/// default build/VCS directory exclusions, and optional .riffle-access.json sidecar support.
/// </summary>
public sealed class LocalFilesystemConnector : IDataConnector, IPartReader
{
    public string ConnectorType => ConnectorTypes.LocalFs;


    private const string AccessFile = ".riffle-access.json";
    private const string IgnoreFile = ".riffleignore";

    private static readonly HashSet<string> DefaultExcludeDirs = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git",
        "node_modules",
        "bin",
        "obj",
        "dist",
        ".venv",
        "__pycache__",
        ".terraform",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(context.Source.Settings.RootPath)) return Task.FromResult(ConnectionTest.NotConnected("Enter the folder to scan."));
        var folder = Path.GetFullPath(context.Source.Settings.RootPath);
        if (!Directory.Exists(folder)) return Task.FromResult(ConnectionTest.NotConnected($"There is no folder at {folder}."));
        try
        {
            foreach (var _ in Directory.EnumerateFileSystemEntries(folder)) break;
            return Task.FromResult(ConnectionTest.Connected(folder));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return Task.FromResult(ConnectionTest.NotConnected($"Riffle's account cannot open {folder}. {ex.Message}"));
        }
    }

    public Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(context.Source.Settings.RootPath)) throw new InvalidOperationException("Enter the folder to scan.");
        var root = ResolveCanonicalPath(Path.GetFullPath(context.Source.Settings.RootPath));
        if (!Directory.Exists(root)) throw new DirectoryNotFoundException($"There is no folder at {root}.");
        return Task.FromResult(new Walk(context, root, cancellationToken).Run());
    }

    public Task<byte[]> ReadAssetSampleAsync(ConnectorContext context, DiscoveredAsset asset, int maxBytes, CancellationToken cancellationToken = default) =>
        ReadAssetPartAsync(context, asset, 0, maxBytes, cancellationToken);

    public async Task<byte[]> ReadAssetPartAsync(ConnectorContext context, DiscoveredAsset asset, long from, int length, CancellationToken cancellationToken = default)
    {
        var rootPath = context.Source.Settings.RootPath
            ?? throw new InvalidOperationException("Enter the folder to scan.");
        var canonicalRoot = ResolveCanonicalPath(Path.GetFullPath(rootPath));

        var relativePath = asset.Path.TrimStart('/', '\\');
        var candidate = Path.GetFullPath(Path.Combine(canonicalRoot, relativePath));
        var canonicalTarget = ResolveCanonicalPath(candidate);

        if (!IsConfinedWithinRoot(canonicalTarget, canonicalRoot))
        {
            throw new UnauthorizedAccessException($"{asset.Path} is outside the folder this source may read.");
        }

        // A pipe or a device says it is empty, and opening one would wait for ever for something to arrive.
        if (new FileInfo(canonicalTarget).Length == 0) return [];
        await using var fs = new FileStream(canonicalTarget, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, useAsync: true);
        fs.Position = Math.Clamp(from, 0, fs.Length);
        var toRead = (int)Math.Min(fs.Length - fs.Position, Math.Max(1, length));
        var buffer = new byte[toRead];
        var offset = 0;
        while (offset < toRead)
        {
            var read = await fs.ReadAsync(buffer.AsMemory(offset, toRead - offset), cancellationToken);
            if (read == 0) break;
            offset += read;
        }

        return offset == buffer.Length ? buffer : buffer[..offset];
    }

    internal static PrincipalRecord AnyLocalAccount { get; } = new("local:posix:world", "Any account on the file server", "group", BroadScope: true);

    internal static bool HasMode(string path, UnixFileMode mode)
    {
        if (OperatingSystem.IsWindows()) return false;
        try
        {
            return (File.GetUnixFileMode(path) & mode) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>One pass over a folder tree, and what it could not cover.</summary>
    private sealed class Walk
    {
        private const int UsualDepth = 32;

        private readonly ConnectorContext _context;
        private readonly string _root;
        private readonly CancellationToken _ct;
        private readonly int _maxDepth;
        private readonly bool _includeHidden;
        private readonly bool _followLinks;
        private readonly HashSet<string> _skipped = new(DefaultExcludeDirs, StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
        private readonly List<string> _ignored;
        private readonly List<string> _warnings = [];
        private readonly List<CoverageGap> _gaps = [];
        private readonly Dictionary<string, PrincipalRecord> _principals = new(StringComparer.Ordinal);
        private readonly List<AccessGrant> _grants = [];
        private readonly Dictionary<string, List<AccessGrant>> _pathGrants = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<DiscoveredAsset> _assets = [];

        // A share can have thousands of each, so they are counted and one is named.
        private readonly List<string> _tooDeep = [];
        private readonly List<string> _locked = [];
        private readonly List<string> _links = [];
        private readonly List<string> _linksOut = [];

        private readonly string _id;
        private string _name;
        private bool _managed = true;
        private bool? _encrypted;
        private string? _classification;
        private bool _isFull;

        public Walk(ConnectorContext context, string root, CancellationToken ct)
        {
            var settings = context.Source.Settings;
            (_context, _root, _ct) = (context, root, ct);
            _maxDepth = Math.Clamp(settings.MaxDepth ?? UsualDepth, 1, 256);
            _includeHidden = settings.IncludeHidden ?? false;
            _followLinks = settings.FollowSymlinks ?? false;
            _skipped.UnionWith((settings.ExcludeDirs ?? []).Where(static d => !string.IsNullOrWhiteSpace(d)).Select(static d => d.Trim()));
            _id = $"local-repo:{SecurityHelpers.Sha256Hex(root)[..12]}";
            _name = Path.GetFileName(Path.TrimEndingDirectorySeparator(root)) is { Length: > 0 } name ? name : root;
            _ignored = ReadIgnoreFile(root, _gaps);
        }

        public ConnectorInventory Run()
        {
            var accessFile = Path.Combine(_root, AccessFile);
            if (File.Exists(accessFile)) ParseAccessSidecar(accessFile, _id, _principals, _grants, _pathGrants, ref _name, ref _managed, ref _encrypted, ref _classification, _gaps);

            _seen.Add(_root);
            Enter(_root, 0, HasMode(_root, UnixFileMode.OtherExecute));

            Tell(_tooDeep, CoverageScopes.Inventory, (n, first) => $"{Words.Count(n, "folder is", "folders are")} more than {Words.Count(_maxDepth, "level")} down and {(n == 1 ? "was" : "were")} not opened, such as {first}. Raise the limit on this source to include {(n == 1 ? "it" : "them")}");
            Tell(_locked, CoverageScopes.Inventory, static (n, first) => $"{Words.Count(n, "folder")} could not be opened, such as {first}");
            if (_isFull) _gaps.Add(_context.ListingStoppedAtLimit(_name));
            if (_links.Count > 0) _warnings.Add($"{Words.Count(_links.Count, "link")} to another place {(_links.Count == 1 ? "was" : "were")} not followed in {_name}, such as {_links[0]}.");
            if (_linksOut.Count > 0) _warnings.Add($"{Words.Count(_linksOut.Count, "link leads", "links lead")} out of {_name} and {(_linksOut.Count == 1 ? "was" : "were")} not followed, such as {_linksOut[0]}.");

            var repository = new RepositoryRecord(
                Id: _id,
                SourceId: _context.Source.Id,
                ConnectorType: ConnectorTypes.LocalFs,
                Name: _name,
                Location: _root,
                Kind: "filesystem",
                Encrypted: _encrypted ?? false,
                PublicAccessEnabled: false,
                Managed: _managed,
                Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["root"] = _root },
                Grants: _grants,
                Region: _context.Source.Settings.Region,
                EncryptionDetails: _encrypted switch
                {
                    true => "The access file states that this volume is encrypted",
                    false => "The access file states that this volume is not encrypted",
                    null => $"Riffle cannot tell whether this volume is encrypted. State it in {AccessFile}.",
                },
                DeclaredClassification: _classification,
                UnverifiedPosture: _encrypted is null ? ["encryption"] : null);

            return new ConnectorInventory(
                ConnectorType: ConnectorTypes.LocalFs,
                SourceId: _context.Source.Id,
                Mode: SourceModes.Local,
                CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
                Principals: _principals.Values.ToList(),
                Repositories: [repository],
                Assets: _assets,
                Warnings: _warnings,
                Gaps: _gaps);
        }

        private void Tell(List<string> places, string scope, Func<int, string, string> sentence)
        {
            if (places.Count > 0) _gaps.Add(new CoverageGap(scope, sentence(places.Count, places[0])));
        }

        private string Relative(string path) => Path.GetRelativePath(_root, path).Replace('\\', '/');

        private void Enter(string folder, int depth, bool othersCanEnter)
        {
            if (depth > _maxDepth)
            {
                _tooDeep.Add(Relative(folder));
                return;
            }

            List<FileSystemInfo> entries;
            try
            {
                entries = new DirectoryInfo(folder).EnumerateFileSystemInfos().OrderBy(static e => e.Name, StringComparer.Ordinal).ToList();
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                _locked.Add(Relative(folder));
                return;
            }

            foreach (var entry in entries)
            {
                _ct.ThrowIfCancellationRequested();
                if (_isFull) return;
                if (entry.Name.Equals(AccessFile, StringComparison.OrdinalIgnoreCase) || entry.Name.Equals(IgnoreFile, StringComparison.OrdinalIgnoreCase)) continue;
                if (!_includeHidden && entry.Name.StartsWith('.')) continue;
                var relative = Relative(entry.FullName);
                if (MatchesAnyIgnorePattern(relative, entry.Name, entry is DirectoryInfo, _ignored)) continue;
                if (entry.LinkTarget is not null && !_followLinks)
                {
                    _links.Add(relative);
                    continue;
                }

                var target = ResolveCanonicalPath(entry.FullName);
                if (!IsConfinedWithinRoot(target, _root))
                {
                    _linksOut.Add(relative);
                }
                else if (entry is DirectoryInfo)
                {
                    // A link can lead back to a folder that is already open.
                    if (!_skipped.Contains(entry.Name) && _seen.Add(target)) Enter(target, depth + 1, othersCanEnter && HasMode(target, UnixFileMode.OtherExecute));
                }
                else if (entry is FileInfo file)
                {
                    if (_assets.Count >= _context.MaxItemsPerRepository) _isFull = true;
                    else Add(file, relative, othersCanEnter && HasMode(target, UnixFileMode.OtherRead));
                }
            }
        }

        private void Add(FileInfo file, string relative, bool othersCanRead)
        {
            var id = $"local:{_context.Source.Id}:{SecurityHelpers.Sha256Hex(relative)[..16]}";
            var grants = _grants.Select(g => g with { TargetResourceId = id }).ToList();
            foreach (var (place, given) in _pathGrants)
            {
                var folder = place.Trim('/');
                if (relative.Equals(folder, StringComparison.OrdinalIgnoreCase) || relative.StartsWith(folder + "/", StringComparison.OrdinalIgnoreCase)) grants.AddRange(given.Select(g => g with { TargetResourceId = id }));
            }

            // Other accounts can read the file if they can also open every folder above it. Only folders
            // inside the scanned root count, because a share is mounted on this host but used from others.
            if (othersCanRead)
            {
                _principals.TryAdd(AnyLocalAccount.Id, AnyLocalAccount);
                grants.Add(new AccessGrant(
                    Id: $"posix-world:{id}",
                    PrincipalId: AnyLocalAccount.Id,
                    PrincipalName: AnyLocalAccount.DisplayName,
                    PrincipalType: "group",
                    Permission: "read",
                    Mechanism: "filesystem-world-readable",
                    TargetResourceId: id,
                    Summary: "The file permissions let any account on the file server read it"));
            }

            _assets.Add(new DiscoveredAsset(
                Id: id,
                CanonicalUri: $"file://{_root.TrimEnd('/')}/{relative}",
                SourceId: _context.Source.Id,
                ConnectorType: ConnectorTypes.LocalFs,
                RepositoryId: _id,
                RepositoryName: _name,
                Name: file.Name,
                Path: relative,
                MimeType: InferMimeType(file.Extension),
                SizeBytes: file.Length,
                LastModifiedAt: file.LastWriteTimeUtc.ToString("O"),
                Grants: grants,
                CreatedAt: file.CreationTimeUtc.ToString("O"),
                Encrypted: _encrypted ?? false));
        }
    }

    private static void ParseAccessSidecar(
        string sidecarPath,
        string repoId,
        Dictionary<string, PrincipalRecord> principals,
        List<AccessGrant> repoGrants,
        Dictionary<string, List<AccessGrant>> pathGrants,
        ref string repoName,
        ref bool managed,
        ref bool? encrypted,
        ref string? declaredClassification,
        List<CoverageGap> gaps)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(sidecarPath));
            var root = doc.RootElement;

            if (root.TryGetProperty("repositoryName", out var rn) && rn.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(rn.GetString()))
            {
                repoName = rn.GetString()!;
            }

            if (root.TryGetProperty("managed", out var m) && m.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                managed = m.GetBoolean();
            }

            if (root.TryGetProperty("encrypted", out var e) && e.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                encrypted = e.GetBoolean();
            }

            if (root.TryGetProperty("declaredClassification", out var dc) && dc.ValueKind == JsonValueKind.String)
            {
                declaredClassification = dc.GetString();
            }

            if (root.TryGetProperty("principals", out var pArr) && pArr.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in pArr.EnumerateArray())
                {
                    var id = el.TryGetProperty("id", out var idProp) ? idProp.GetString() : null;
                    if (string.IsNullOrWhiteSpace(id)) continue;

                    List<string>? memberIds = null;
                    if (el.TryGetProperty("memberIds", out var mProp) && mProp.ValueKind == JsonValueKind.Array)
                    {
                        memberIds = mProp.EnumerateArray()
                            .Where(static x => x.ValueKind == JsonValueKind.String)
                            .Select(static x => x.GetString()!)
                            .ToList();
                    }

                    principals[id] = new PrincipalRecord(
                        Id: id,
                        DisplayName: el.TryGetProperty("displayName", out var dn) ? dn.GetString() ?? id : id,
                        Type: el.TryGetProperty("type", out var tp) ? tp.GetString() ?? "user" : "user",
                        Email: el.TryGetProperty("email", out var em) && em.ValueKind == JsonValueKind.String ? em.GetString() : null,
                        External: el.TryGetProperty("external", out var ext) && ext.ValueKind == JsonValueKind.True,
                        MemberIds: memberIds,
                        MemberCount: el.TryGetProperty("memberCount", out var mc) && mc.ValueKind == JsonValueKind.Number ? mc.GetInt32() : null,
                        BroadScope: el.TryGetProperty("broadScope", out var bs) && bs.ValueKind == JsonValueKind.True);
                }
            }

            if (root.TryGetProperty("repositoryGrants", out var rgArr) && rgArr.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in rgArr.EnumerateArray())
                {
                    var grant = ParseGrantElement(el, repoId);
                    if (grant is not null) repoGrants.Add(grant);
                }
            }

            if (root.TryGetProperty("pathGrants", out var pgObj) && pgObj.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in pgObj.EnumerateObject())
                {
                    if (prop.Value.ValueKind != JsonValueKind.Array) continue;
                    var list = new List<AccessGrant>();
                    foreach (var el in prop.Value.EnumerateArray())
                    {
                        var grant = ParseGrantElement(el, repoId);
                        if (grant is not null) list.Add(grant);
                    }

                    pathGrants[prop.Name] = list;
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException)
        {
            gaps.Add(new CoverageGap(CoverageScopes.Identity, $"{AccessFile} could not be read, so who can reach these files is not known. {(ex is JsonException json ? Words.JsonProblem(json) : ex.Message)}".TrimEnd('.')));
        }
    }

    private static AccessGrant? ParseGrantElement(JsonElement el, string targetResourceId)
    {
        var principalId = el.TryGetProperty("principalId", out var p) ? p.GetString() : null;
        if (string.IsNullOrWhiteSpace(principalId)) return null;

        return new AccessGrant(
            Id: el.TryGetProperty("id", out var id) ? id.GetString() ?? Guid.NewGuid().ToString("N")[..12] : Guid.NewGuid().ToString("N")[..12],
            PrincipalId: principalId,
            PrincipalName: el.TryGetProperty("principalName", out var pn) ? pn.GetString() ?? principalId : principalId,
            PrincipalType: el.TryGetProperty("principalType", out var pt) ? pt.GetString() ?? "group" : "group",
            Permission: el.TryGetProperty("permission", out var perm) ? perm.GetString() ?? "read" : "read",
            Mechanism: el.TryGetProperty("mechanism", out var mech) ? mech.GetString() ?? "direct" : "direct",
            TargetResourceId: targetResourceId,
            Summary: el.TryGetProperty("summary", out var sum) ? sum.GetString() ?? "Sidecar access grant" : "Sidecar access grant",
            External: el.TryGetProperty("external", out var ext) && ext.ValueKind == JsonValueKind.True,
            Anonymous: el.TryGetProperty("anonymous", out var anon) && anon.ValueKind == JsonValueKind.True,
            LinkScope: el.TryGetProperty("linkScope", out var ls) && ls.ValueKind == JsonValueKind.String ? ls.GetString() : null,
            ExpiresAt: el.TryGetProperty("expiresAt", out var exp) && exp.ValueKind == JsonValueKind.String ? exp.GetString() : null);
    }

    private static string ResolveCanonicalPath(string fullPath)
    {
        try
        {
            if (File.Exists(fullPath))
            {
                return File.ResolveLinkTarget(fullPath, returnFinalTarget: true)?.FullName ?? fullPath;
            }

            if (Directory.Exists(fullPath))
            {
                return Directory.ResolveLinkTarget(fullPath, returnFinalTarget: true)?.FullName ?? fullPath;
            }
        }
        catch (IOException)
        {
            // Fall back to Path.GetFullPath
        }

        return Path.GetFullPath(fullPath);
    }

    private static bool IsConfinedWithinRoot(string candidatePath, string canonicalRoot)
    {
        var normRoot = canonicalRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var normCand = candidatePath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

        return normCand.Equals(normRoot, comparison) ||
               normCand.StartsWith(normRoot + Path.DirectorySeparatorChar, comparison);
    }

    private static List<string> ReadIgnoreFile(string canonicalRoot, List<CoverageGap> gaps)
    {
        var patterns = new List<string>();
        var ignorePath = Path.Combine(canonicalRoot, IgnoreFile);
        if (!File.Exists(ignorePath)) return patterns;

        try
        {
            foreach (var raw in File.ReadLines(ignorePath))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#')) continue;
                patterns.Add(line.Replace('\\', '/'));
                if (patterns.Count >= 200) break;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            gaps.Add(new CoverageGap(CoverageScopes.Inventory, $"{IgnoreFile} could not be read, so nothing was left out"));
        }

        return patterns;
    }

    private static bool MatchesAnyIgnorePattern(
        string relativePath,
        string entryName,
        bool isDirectory,
        IReadOnlyList<string> patterns)
    {
        if (patterns.Count == 0) return false;

        foreach (var rawPattern in patterns)
        {
            var dirOnly = rawPattern.EndsWith('/');
            if (dirOnly && !isDirectory) continue;

            var pattern = rawPattern.Trim('/');
            if (pattern.Length == 0) continue;

            if (!pattern.Contains('/'))
            {
                if (SimpleWildcardMatch(entryName, pattern)) return true;
            }

            if (SimpleWildcardMatch(relativePath, pattern)) return true;
            if (relativePath.StartsWith(pattern + "/", StringComparison.OrdinalIgnoreCase)) return true;
        }

        return false;
    }

    private static bool SimpleWildcardMatch(string input, string pattern)
    {
        // Fast iterative glob matcher supporting '*' and '**' without regex backtracking
        var normPattern = pattern.Replace("**", "*", StringComparison.Ordinal);
        int i = 0, p = 0, starIdx = -1, matchIdx = 0;

        while (i < input.Length)
        {
            if (p < normPattern.Length &&
                (normPattern[p] == '?' || char.ToLowerInvariant(normPattern[p]) == char.ToLowerInvariant(input[i])))
            {
                i++;
                p++;
            }
            else if (p < normPattern.Length && normPattern[p] == '*')
            {
                starIdx = p++;
                matchIdx = i;
            }
            else if (starIdx != -1)
            {
                p = starIdx + 1;
                i = ++matchIdx;
            }
            else
            {
                return false;
            }
        }

        while (p < normPattern.Length && normPattern[p] == '*') p++;
        return p == normPattern.Length;
    }

    internal static string InferMimeType(string ext) => ext.ToLowerInvariant() switch
    {
        ".csv" => "text/csv",
        ".tsv" => "text/tab-separated-values",
        ".psv" => "text/plain",
        ".json" => "application/json",
        ".yaml" or ".yml" => "application/yaml",
        ".xml" => "application/xml",
        ".html" or ".htm" => "text/html",
        ".pdf" => "application/pdf",
        ".docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ".pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ".odt" => "application/vnd.oasis.opendocument.text",
        ".ods" => "application/vnd.oasis.opendocument.spreadsheet",
        ".odp" => "application/vnd.oasis.opendocument.presentation",
        ".rtf" => "application/rtf",
        ".zip" => "application/zip",
        ".gz" or ".tgz" => "application/gzip",
        ".tar" => "application/x-tar",
        ".eml" => "message/rfc822",
        ".ics" => "text/calendar",
        ".vcf" => "text/vcard",
        ".md" => "text/markdown",
        ".png" => "image/png",
        ".jpg" or ".jpeg" => "image/jpeg",
        _ => "text/plain",
    };
}
