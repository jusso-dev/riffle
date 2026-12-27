using Microsoft.AspNetCore.Connections;
using Riffle.Core;
using Riffle.Engine;
using Riffle.Engine.Store;
using Riffle.Server;

// No pattern should ever need this long. If one does, the file is listed as not read and the scan goes on.
AppContext.SetData("REGEX_DEFAULT_MATCH_TIMEOUT", TimeSpan.FromSeconds(20));

var isServing = args.Length == 0 || args[0].Equals("serve", StringComparison.OrdinalIgnoreCase) || (args[0].StartsWith('-') && args[0] is not ("--help" or "-h"));
if (!isServing || args.Contains("--help") || args.Contains("-h")) return await Cli.RunAsync(args, Console.Out, Console.Error);

var given = args.Length > 0 && !args[0].StartsWith('-') ? args[1..] : args;
RiffleServerOptions options;
try
{
    if (Cli.ReadServerOptions(given, RiffleServerOptions.FromEnvironment(), Console.Error) is not { } read) return Cli.NotDone;
    options = read;
    options.ValidateSecurityGuard();
}
catch (InvalidOperationException ex)
{
    Console.Error.WriteLine(ex.Message);
    return Cli.NotIntact;
}

// A key that was chosen has to work. Without one, Riffle makes its own and keeps it beside the database.
var keyPath = options.SigningKeyPath ?? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(options.DbPath))!, "signing-key.pem");
EvidenceSigner? signer = null;
var isNewKey = false;
try
{
    signer = EvidenceSigner.Open(keyPath, create: options.SigningKeyPath is null, out isNewKey);
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
{
    Console.Error.WriteLine($"Evidence cannot be signed. {ex.Message}");
    if (options.SigningKeyPath is not null) return Cli.NotDone;
}

using var disposeSigner = signer;
TesseractReader? pictures;
try
{
    pictures = TesseractReader.FromEnvironment();
}
catch (InvalidOperationException ex)
{
    Console.Error.WriteLine($"Riffle cannot read the text in pictures. {ex.Message}");
    return Cli.NotDone;
}

using var disposePictures = pictures;
if (pictures is not null) Console.WriteLine($"Reading the text in pictures with Tesseract{(pictures.HasNetwork ? ". This system did not let Riffle cut it off from the network" : ", cut off from the network")}.");
using var store = new SqliteRiffleStore(options.DbPath);
var engine = new RiffleEngine(store, dataResidency: options.DataResidency) { Signer = signer, Pictures = pictures };
if (isNewKey) engine.RecordAuditEvent("evidence.key_created", $"Made a key to sign evidence with. Its fingerprint is {signer!.Fingerprint}.", null, "riffle", "default");

var interrupted = engine.RecoverInterruptedScans();
if (interrupted > 0) Console.WriteLine($"Closed {Words.Count(interrupted, "scan")} that did not finish before Riffle last stopped.");

if (options.AutoBootstrapDemo && store.ListSources().Count == 0)
{
    var sample = await engine.BootstrapDemoTenancyAsync(options.DemoFixturesPath);
    Console.WriteLine($"Added made-up sample data: {Words.Count(sample.SourcesConfigured, "source")} and {Words.Count(sample.FindingsCount, "finding")}.");
}

await using var app = RiffleApiHost.BuildApp(engine, options);
try
{
    await app.StartAsync();
}
catch (IOException ex)
{
    Console.Error.WriteLine($"Riffle could not listen on {options.Host}:{options.Port}. {(ex.InnerException is AddressInUseException ? "Something else is using that port. Choose another, with --port." : ex.Message)}");
    return Cli.NotDone;
}

Console.WriteLine($"Riffle {RiffleApiHost.ProductVersion} is listening on http://{options.Host}:{options.Port}");
Console.WriteLine($"Database: {Path.GetFullPath(options.DbPath)}. {(string.IsNullOrWhiteSpace(options.ApiKey) ? "No key is set, so anyone who can reach this address can use it." : "People need a key to sign in.")}");
if (signer is not null) Console.WriteLine($"Evidence is signed with the key {signer.Fingerprint}");
await app.WaitForShutdownAsync();
return Cli.Done;
