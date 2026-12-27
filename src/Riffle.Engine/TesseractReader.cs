using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using Riffle.Classifiers;

namespace Riffle.Engine;

/// <summary>
/// Reads the text in pictures with Tesseract, on this computer. It is only used when RIFFLE_TESSERACT names the program.
/// The pictures come from anywhere, so the program is given one at a time, through a pipe, in a process of its own that
/// has none of Riffle's settings or secrets, cannot write a file, and is stopped when it takes too long or too much memory.
/// </summary>
public sealed class TesseractReader : IPictureReader, IDisposable
{
    private const int MostSeconds = 45;
    private const int MostMegabytes = 2048;
    private const int LargestPicture = 20 * 1024 * 1024;
    private const int MostText = 512 * 1024;

    /// <summary>
    /// Sets the limits, and then becomes the program. What to run comes after it as separate words, so nothing in them is
    /// taken for a command. A limit that a system does not have is left out.
    /// </summary>
    private const string Limits = "ulimit -c 0; ulimit -f 0; ulimit -n 64; ulimit -t \"$1\"; ulimit -v \"$2\" 2>/dev/null; shift 2; exec \"$@\"";

    private static readonly string[] WithoutNetwork = ["unshare", "--user", "--map-root-user", "--net", "--"];

    private readonly string _program;
    private readonly string _language;
    private readonly string? _data;
    private readonly TimeSpan _patience;
    private readonly SemaphoreSlim _turns = new(Math.Clamp(Environment.ProcessorCount / 2, 1, 4));

    /// <param name="program">The full path of the program.</param>
    /// <param name="language">Which of its languages to use, such as "eng" or "eng+vie".</param>
    /// <param name="data">Where its languages are, when it is not where the program expects.</param>
    /// <exception cref="InvalidOperationException">The program cannot be used. The message says why.</exception>
    public TesseractReader(string program, string language = "eng", string? data = null, TimeSpan? patience = null)
    {
        (_program, _language, _data, _patience) = (program, language, data, patience ?? TimeSpan.FromSeconds(MostSeconds));
        if (!Path.IsPathFullyQualified(program) || !File.Exists(program)) throw new InvalidOperationException($"RIFFLE_TESSERACT has to be the full path of the Tesseract program, and there is none at '{program}'.");
        if (language.Length is 0 or > 60 || !language.All(static c => char.IsAsciiLetterOrDigit(c) || c is '_' or '+')) throw new InvalidOperationException($"RIFFLE_TESSERACT_LANGUAGE is not the name of a language: '{language}'.");

        HasNetwork = OperatingSystem.IsWindows() || Run([.. WithoutNetwork, "true"], default, out _) != 0;
        if (Run([_program, "--list-langs"], default, out var languages) != 0) throw new InvalidOperationException($"The program at '{program}' could not be started, or is not Tesseract.");
        var known = languages.Split('\n', StringSplitOptions.TrimEntries).ToHashSet(StringComparer.Ordinal);
        if (language.Split('+').FirstOrDefault(l => !known.Contains(l)) is { } missing) throw new InvalidOperationException($"Tesseract does not have the language '{missing}'. Install it, or set RIFFLE_TESSERACT_LANGUAGE to one it has.");
    }

    /// <summary>True when the system did not let Riffle cut the program off from the network. It has no need of one.</summary>
    public bool HasNetwork { get; }

    /// <summary>The reader that the settings ask for, or null when they ask for none.</summary>
    public static TesseractReader? FromEnvironment() =>
        Environment.GetEnvironmentVariable("RIFFLE_TESSERACT") is { Length: > 0 } program
            ? new TesseractReader(program.Trim(), Environment.GetEnvironmentVariable("RIFFLE_TESSERACT_LANGUAGE") is { Length: > 0 } language ? language.Trim() : "eng", Environment.GetEnvironmentVariable("TESSDATA_PREFIX"))
            : null;

    public string? Read(ReadOnlyMemory<byte> picture)
    {
        if (picture.Length > LargestPicture) return null;
        _turns.Wait();
        try
        {
            // Pictures come through a pipe and text goes back through another, so no name from a source ever reaches the program.
            string[] command = [_program, "stdin", "stdout", "-l", _language, "--psm", "3"];
            return Run(HasNetwork ? command : [.. WithoutNetwork, .. command], picture, out var text) == 0 ? text : null;
        }
        finally
        {
            _turns.Release();
        }
    }

    /// <returns>What the program ended with, or -1 when it could not be started or was stopped.</returns>
    private int Run(string[] command, ReadOnlyMemory<byte> input, out string output)
    {
        output = string.Empty;
        var start = new ProcessStartInfo
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = new UTF8Encoding(false),
            WorkingDirectory = Path.GetPathRoot(Environment.SystemDirectory) is { Length: > 0 } root ? root : "/",
        };
        if (OperatingSystem.IsWindows())
        {
            start.FileName = command[0];
            foreach (var word in command.Skip(1)) start.ArgumentList.Add(word);
        }
        else
        {
            start.FileName = "/bin/sh";
            foreach (var word in (string[])["-c", Limits, "sh", $"{(int)Math.Ceiling(_patience.TotalSeconds)}", $"{MostMegabytes * 1024}", .. command]) start.ArgumentList.Add(word);
        }

        // Riffle's own settings hold keys and passwords.
        start.Environment.Clear();
        start.Environment["PATH"] = "/usr/local/bin:/usr/bin:/bin";
        start.Environment["LC_ALL"] = "C.UTF-8";
        start.Environment["OMP_THREAD_LIMIT"] = "1";
        if (_data is not null) start.Environment["TESSDATA_PREFIX"] = _data;
        if (OperatingSystem.IsWindows() && Environment.GetEnvironmentVariable("SystemRoot") is { } system) start.Environment["SystemRoot"] = system;

        using var process = new Process { StartInfo = start };
        try
        {
            process.Start();
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            return -1;
        }

        using var limit = new CancellationTokenSource(_patience);
        try
        {
            var text = ReadAsync(process.StandardOutput, MostText, limit.Token);
            var complaints = ReadAsync(process.StandardError, 0, limit.Token);
            var sent = SendAsync(process, input, limit.Token);
            Task.WhenAll(text, complaints, sent, process.WaitForExitAsync(limit.Token)).GetAwaiter().GetResult();
            output = text.Result;
            return process.ExitCode;
        }
        catch (OperationCanceledException)
        {
            return -1;
        }
        finally
        {
            Stop(process);
        }
    }

    private static async Task SendAsync(Process process, ReadOnlyMemory<byte> input, CancellationToken cancellationToken)
    {
        try
        {
            await process.StandardInput.BaseStream.WriteAsync(input, cancellationToken);
            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // The program stopped before it had read it all. How it ended says why.
        }
    }

    /// <summary>Reads to the end, so that the program is never left waiting, and keeps no more than it was asked to.</summary>
    private static async Task<string> ReadAsync(StreamReader reader, int most, CancellationToken cancellationToken)
    {
        var kept = new StringBuilder();
        var buffer = new char[4096];
        int read;
        while ((read = await reader.ReadAsync(buffer.AsMemory(), cancellationToken)) > 0)
        {
            if (kept.Length < most) kept.Append(buffer, 0, Math.Min(read, most - kept.Length));
        }

        return kept.ToString();
    }

    private static void Stop(Process process)
    {
        try
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            // It ended by itself in the meantime.
        }
    }

    public void Dispose() => _turns.Dispose();
}
