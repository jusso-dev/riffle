using System.Data.Common;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Text;
using System.Text.Unicode;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>What connecting to one kind of database server has in common with connecting to another.</summary>
internal static class DatabaseServer
{
    /// <summary>A longer value is cut, and the table is then said to have been read in part.</summary>
    public const int LongestValue = 64 * 1024;

    /// <summary>How long to wait before each further try, when the server was too busy or could not be reached for a moment.</summary>
    public static readonly TimeSpan[] Waits = [TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(2)];

    /// <summary>How many rows to read from each table. A database server reads them in no time, and charges nothing for each one.</summary>
    public static int RowsToRead(SourceSettings settings) => Math.Clamp(settings.MaxSampleRows ?? 1_000, 1, 10_000);

    public static bool HasPassword(SourceSettings settings) => !string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar);

    /// <summary>The account to sign in with. Only the names of the variables that hold it are ever saved.</summary>
    public static (string User, string? Password) Account(SourceSettings settings)
    {
        return (Read(settings.UsernameEnvVar) ?? throw new InvalidOperationException("Name the environment variable that holds the user name."), Read(settings.DelegatedTokenEnvVar));

        static string? Read(string? name) => string.IsNullOrWhiteSpace(name) ? null
            : Environment.GetEnvironmentVariable(name.Trim()) is { Length: > 0 } value ? value.Trim()
            : throw new InvalidOperationException($"The environment variable {name.Trim()} is not set on Riffle's server.");
    }

    public static bool IsWanted(SourceSettings settings, string database) =>
        settings.IncludeSites is not { Count: > 0 } wanted || wanted.Any(w => w.Trim().Equals(database, StringComparison.OrdinalIgnoreCase));

    public static bool IsWanted(SourceSettings settings, string schema, string table) =>
        settings.TableAllowlist is not { Count: > 0 } wanted || wanted.Any(w => w.Trim().Equals(table, StringComparison.OrdinalIgnoreCase) || w.Trim().Equals($"{schema}.{table}", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Asks a question and gives the rows as they arrive. When fewer are wanted than the server has, it is told to
    /// stop, because a driver otherwise fetches all the rest before it lets go.
    /// </summary>
    /// <param name="explain">Says in plain words what went wrong.</param>
    /// <param name="values">What goes with the question, as @a, @b and so on, sent apart from it.</param>
    public static async IAsyncEnumerable<object?[]> RowsAsync(
        DbConnection connection, string sql, Func<Exception, Exception> explain, [EnumeratorCancellation] CancellationToken cancellationToken, params string[] values)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        for (var i = 0; i < values.Length; i++)
        {
            var value = command.CreateParameter();
            (value.ParameterName, value.Value) = ($"@{(char)('a' + i)}", values[i]);
            command.Parameters.Add(value);
        }

        DbDataReader? reader = null;
        var isDone = false;
        try
        {
            while (true)
            {
                object?[]? row = null;
                try
                {
                    reader ??= await command.ExecuteReaderAsync(cancellationToken);
                    if (await reader.ReadAsync(cancellationToken))
                    {
                        row = new object?[reader.FieldCount];
                        for (var i = 0; i < row.Length; i++) row[i] = reader.IsDBNull(i) ? null : reader.GetValue(i);
                    }
                }
                catch (Exception ex) when (ex is not (OperationCanceledException or OutOfMemoryException))
                {
                    isDone = true;
                    throw explain(ex);
                }

                if (row is null)
                {
                    isDone = true;
                    yield break;
                }

                yield return row;
            }
        }
        finally
        {
            try
            {
                if (!isDone && reader is not null) command.Cancel();
                if (reader is not null) await reader.DisposeAsync();
            }
            catch (Exception ex) when (ex is DbException or IOException or InvalidOperationException or OperationCanceledException)
            {
                // The server says that it stopped, which is what it was asked to do.
            }
        }
    }

    /// <summary>Says in plain words why a server could not be reached, or null when the problem is something else.</summary>
    public static string? WhyNotReached(Exception problem, string where)
    {
        for (var cause = problem; cause is not null; cause = cause.InnerException)
        {
            switch (cause)
            {
                case SocketException { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData }: return $"There is no server called {where}. Check the address.";
                case SocketException: return $"Nothing answered at {where}. Check the address, and that Riffle's server can reach it.";
                case AuthenticationException: return $"Riffle could not make a secure connection to {where}. Its certificate may have expired, be for another name, or be one this server does not trust.";
                case TimeoutException: return $"{where} did not answer in time.";
            }
        }

        return null;
    }

    public static string NoEncryption(string where) => $"{where} does not offer an encrypted connection, so Riffle did not sign in.";

    public static string WrongPassword(string where) => $"{where} did not accept the sign-in. Check the user name and password.";

    /// <summary>Text that a column for files holds, or null when it is something else, such as a picture.</summary>
    public static string? Text(ReadOnlySpan<byte> value) =>
        Utf8.IsValid(value) && !value.ContainsAnyInRange((byte)0, (byte)8) ? Encoding.UTF8.GetString(value) : null;
}
