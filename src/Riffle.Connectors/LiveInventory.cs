using System.Text;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Collects what a live source holds and who can reach it, so that every connector states these the
/// same way. <paramref name="itemKinds"/> says in words what the items are, such as "jobs and logs".
/// </summary>
internal sealed class LiveInventory(ConnectorContext context, PagedApi api, string itemKinds)
{
    private const string InlineKey = "inlineContent";
    private readonly Dictionary<string, PrincipalRecord> _principals = new(StringComparer.Ordinal);
    private readonly List<RepositoryRecord> _repositories = [];
    private readonly List<DiscoveredAsset> _assets = [];

    public static PrincipalRecord Anyone { get; } = new("public:anyone", "Anyone, without signing in", "anonymous", External: true, BroadScope: true);

    public List<string> Warnings { get; } = [];

    /// <summary>True once the source's item limit is reached. What is left out is recorded.</summary>
    public bool IsFull() => api.IsFull(_assets.Count, itemKinds);

    public bool HasItems => _assets.Count > 0;

    /// <summary>Keeps someone who is only named as a member of a group.</summary>
    public PrincipalRecord Know(PrincipalRecord who) => _principals.TryAdd(who.Id, who) ? who : _principals[who.Id];

    /// <summary>States that someone can reach something, by the means the server gave.</summary>
    public AccessGrant Grant(PrincipalRecord who, string mechanism, string target, string permission = "read", string? summary = null)
    {
        who = Know(who);
        var isAnyone = who.Type == "anonymous";
        return new AccessGrant(
            $"{mechanism}:{target}:{who.Id}:{permission}", who.Id, who.DisplayName, who.Type, permission, mechanism, target,
            summary ?? $"{who.DisplayName} can {permission} it", External: who.External, Anonymous: isAnyone, LinkScope: isAnyone ? "anonymous" : null);
    }

    /// <summary>
    /// Adds a place that holds items. Access given here applies to every item in it, so access that
    /// differs between items belongs on the items.
    /// </summary>
    public RepositoryRecord Repository(
        string id, string name, string location, string kind, IReadOnlyList<AccessGrant> grants,
        bool encrypted = true, string? publicReason = null, Dictionary<string, string>? tags = null, string? region = null, string? encryptionDetails = null, string? label = null, IReadOnlyList<string>? unverified = null)
    {
        var repository = new RepositoryRecord(
            id, context.Source.Id, context.Source.ConnectorType, name, location, kind, encrypted, publicReason is not null, true,
            tags ?? [], grants, Region: region ?? context.Source.Settings.Region, EncryptionDetails: encryptionDetails, PublicAccessReason: publicReason, DeclaredClassification: label, UnverifiedPosture: unverified);
        _repositories.Add(repository);
        return repository;
    }

    /// <summary>Adds an item. Leave its size or dates out when the server does not state them.</summary>
    public DiscoveredAsset Item(
        RepositoryRecord repository, string id, string name, string path, string address, string mimeType, IReadOnlyList<AccessGrant> grants,
        Dictionary<string, string> metadata, long size = 0, string? modified = null, string? created = null, string? owner = null)
    {
        var asset = new DiscoveredAsset(
            id, address, context.Source.Id, context.Source.ConnectorType, repository.Id, repository.Name, name, path, mimeType, size,
            modified ?? string.Empty, grants, CreatedAt: created, OwnerDisplayName: owner, Encrypted: repository.Encrypted, Metadata: metadata);
        _assets.Add(asset);
        return asset;
    }

    /// <summary>Adds an item whose whole text came with the listing, so it is not asked for again.</summary>
    public void Text(
        RepositoryRecord repository, string id, string name, string path, string address, string mimeType, IReadOnlyList<AccessGrant> grants,
        string text, string? modified = null, string? created = null, string? owner = null) =>
        Item(repository, id, name, path, address, mimeType, grants, new Dictionary<string, string> { [InlineKey] = text }, Encoding.UTF8.GetByteCount(text), modified, created, owner);

    /// <summary>The text an item was listed with, or null when it has to be read from the server.</summary>
    public static byte[]? ListedText(DiscoveredAsset asset, int maxBytes) =>
        asset.Metadata?.TryGetValue(InlineKey, out var text) == true ? Cut(Encoding.UTF8.GetBytes(text), maxBytes) : null;

    public static byte[] Cut(byte[] bytes, int maxBytes) => bytes.Length <= maxBytes ? bytes : bytes[..maxBytes];

    public ConnectorInventory Build() => new(
        context.Source.ConnectorType, context.Source.Id, "live", DateTimeOffset.UtcNow.ToString("O"), [.. _principals.Values], _repositories, _assets, Warnings);
}
