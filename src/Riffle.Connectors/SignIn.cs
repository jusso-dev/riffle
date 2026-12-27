using System.Net.Http.Headers;
using System.Text;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>Turns the environment variables a source names into what its server expects.</summary>
internal static class SignIn
{
    /// <summary>
    /// Reads a token, or a user name and password written as <c>user:password</c> or kept in two
    /// variables. A variable that is named but not set is an error, because going on without it would
    /// look at the server as a visitor.
    /// </summary>
    public static (AuthenticationHeaderValue? Header, string Identity) Read(SourceSettings settings)
    {
        if (settings.DelegatedTokenEnvVar?.Trim() is { Length: > 0 } variable)
        {
            var value = Required(variable);
            if (value.StartsWith("ApiKey ", StringComparison.OrdinalIgnoreCase)) return (new AuthenticationHeaderValue("ApiKey", value["ApiKey ".Length..].Trim()), $"env:{variable}");
            if (value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) value = value["Bearer ".Length..].Trim();
            return (value.Contains(':', StringComparison.Ordinal) ? Basic(value) : new AuthenticationHeaderValue("Bearer", value), $"env:{variable}");
        }

        if (settings.UsernameEnvVar?.Trim() is { Length: > 0 } user && settings.ClientSecretEnvVar?.Trim() is { Length: > 0 } password)
        {
            return (Basic($"{Required(user)}:{Required(password)}"), $"env:{user}");
        }

        return (null, "not signed in");
    }

    private static AuthenticationHeaderValue Basic(string userAndPassword) => new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(userAndPassword)));

    private static string Required(string variable) =>
        Environment.GetEnvironmentVariable(variable)?.Trim() is { Length: > 0 } value ? value : throw new InvalidOperationException($"The environment variable '{variable}' is not set.");
}
