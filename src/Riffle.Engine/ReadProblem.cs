using System.Net;

namespace Riffle.Engine;

/// <summary>Says in plain words why an item could not be read, and whether it is worth another try.</summary>
internal static class ReadProblem
{
    /// <summary>How long to wait before each further try, after a download was cut off.</summary>
    public static readonly TimeSpan[] Waits = [TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(2)];

    /// <summary>
    /// True when the connection was lost while the item was arriving. A refusal or a failure to answer has been
    /// tried again already, where the request was sent.
    /// </summary>
    public static bool MayPass(Exception problem) => problem is HttpIOException || problem.InnerException is HttpIOException;

    public static string Describe(Exception problem) => problem switch
    {
        _ when MayPass(problem) => "The connection was lost while it was being read, three times",
        HttpRequestException { StatusCode: HttpStatusCode.Unauthorized } => "The source did not accept Riffle's credentials (HTTP 401)",
        HttpRequestException { StatusCode: HttpStatusCode.Forbidden } => "The source does not let Riffle read it (HTTP 403)",
        HttpRequestException { StatusCode: HttpStatusCode.NotFound or HttpStatusCode.Gone } http => $"It was no longer there when Riffle went to read it (HTTP {(int)http.StatusCode!})",
        HttpRequestException { StatusCode: HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable } http => $"The source was too busy to send it, although Riffle waited and asked again (HTTP {(int)http.StatusCode!})",
        HttpRequestException { StatusCode: { } status } => (int)status >= 500 ? $"The source had a fault of its own (HTTP {(int)status})" : $"The source refused the request (HTTP {(int)status})",
        HttpRequestException => "The source could not be reached",
        TaskCanceledException or TimeoutException => "The source took too long to answer",
        UnauthorizedAccessException when problem.Message.StartsWith("Access to the path", StringComparison.Ordinal) => "Riffle's account is not allowed to open it",
        FileNotFoundException or DirectoryNotFoundException => "It was no longer there when Riffle went to read it",
        _ => problem.Message.TrimEnd('.'),
    };
}
