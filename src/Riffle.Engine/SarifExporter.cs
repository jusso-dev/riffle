using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>
/// Zero-reflection OASIS SARIF 2.1.0 exporter using Utf8JsonWriter (100% Native AOT compatible)
/// for ingesting Riffle DSPM findings into GitHub Advanced Security, GitLab, Azure DevOps, or SIEMs.
/// </summary>
public static class SarifExporter
{
    public static string ExportFindingsSarif(
        IReadOnlyList<FindingRecord> findings,
        string toolVersion = "0.1.0")
    {
        var active = findings
            .Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview)
            .OrderByDescending(static f => f.RiskScore)
            .ToList();

        var distinctRules = active
            .Select(static f => (Id: BuildRuleId(f), Category: f.Category, PrimaryData: f.DataClasses.FirstOrDefault() ?? "PSPF"))
            .GroupBy(static r => r.Id, StringComparer.Ordinal)
            .Select(static g => g.First())
            .ToList();

        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteString("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
            writer.WriteString("version", "2.1.0");

            writer.WriteStartArray("runs");
            writer.WriteStartObject();

            // Tool driver metadata
            writer.WriteStartObject("tool");
            writer.WriteStartObject("driver");
            writer.WriteString("name", "Riffle");
            writer.WriteString("version", toolVersion);
            writer.WriteString("informationUri", "https://github.com/jusso-dev/riffle");

            writer.WriteStartArray("rules");
            foreach (var rule in distinctRules)
            {
                writer.WriteStartObject();
                writer.WriteString("id", rule.Id);
                writer.WriteStartObject("shortDescription");
                writer.WriteString("text", rule.Category switch
                {
                    "exposed-secrets" => "A password or key that too many people can read",
                    "public-sensitive-exposure" => "Sensitive data that anyone can read",
                    "pspf-spillage" => "A marked document in a place not meant for its marking",
                    "shadow-sensitive-data" => "Sensitive data out of place, such as an old copy",
                    _ => "Sensitive data that too many people can read",
                });
                writer.WriteEndObject();
                writer.WriteStartObject("properties");
                writer.WriteStartArray("tags");
                writer.WriteStringValue("security");
                writer.WriteStringValue("data-security");
                writer.WriteStringValue("australia");
                writer.WriteStringValue(rule.Category);
                writer.WriteEndArray();
                writer.WriteEndObject();
                writer.WriteEndObject();
            }

            writer.WriteEndArray(); // rules
            writer.WriteEndObject(); // driver
            writer.WriteEndObject(); // tool

            // Results
            writer.WriteStartArray("results");
            foreach (var f in active)
            {
                writer.WriteStartObject();
                writer.WriteString("ruleId", BuildRuleId(f));
                writer.WriteString("level", MapSarifLevel(f.Severity));

                writer.WriteStartObject("message");
                writer.WriteString("text", $"{f.Title}. {f.Summary}");
                writer.WriteEndObject();

                writer.WriteStartArray("locations");
                writer.WriteStartObject();
                writer.WriteStartObject("physicalLocation");
                writer.WriteStartObject("artifactLocation");
                writer.WriteString("uri", f.CanonicalUri);
                writer.WriteEndObject();
                writer.WriteEndObject();
                if (f.FoundIn is { Count: > 0 } parts)
                {
                    // SARIF's own way to name a part of a file, such as a sheet or a message.
                    writer.WriteStartArray("logicalLocations");
                    foreach (var part in parts)
                    {
                        writer.WriteStartObject();
                        writer.WriteString("fullyQualifiedName", part.Name);
                        writer.WriteEndObject();
                    }

                    writer.WriteEndArray();
                }

                writer.WriteEndObject();
                writer.WriteEndArray();

                writer.WriteStartObject("partialFingerprints");
                writer.WriteString("riffleFindingFingerprint", f.Fingerprint);
                writer.WriteEndObject();

                writer.WriteStartObject("properties");
                writer.WriteString("findingId", f.Id);
                writer.WriteNumber("riskScore", f.RiskScore);
                writer.WriteString("severity", f.Severity);
                writer.WriteString("connectorType", f.ConnectorType);
                writer.WriteString("repositoryName", f.RepositoryName);
                if (f.PspfLevel is not null) writer.WriteString("pspfLevel", f.PspfLevel);
                writer.WriteNumber("maskedSampleCount", f.MaskedSamples.Count);

                writer.WriteStartArray("dataClasses");
                foreach (var dc in f.DataClasses) writer.WriteStringValue(dc);
                writer.WriteEndArray();

                // How many different values of each kind, so that a rule can tell one from ten thousand.
                writer.WriteStartObject("dataCounts");
                foreach (var (kind, count) in f.DataCounts ?? []) writer.WriteNumber(kind, count);
                writer.WriteEndObject();

                writer.WriteStartArray("exposures");
                foreach (var ex in f.Exposures) writer.WriteStringValue(ex);
                writer.WriteEndArray();

                writer.WriteStartArray("complianceControls");
                foreach (var ctrl in f.ComplianceControls) writer.WriteStringValue($"{ctrl.Framework}:{ctrl.ControlId}");
                writer.WriteEndArray();

                writer.WriteEndObject(); // properties
                writer.WriteEndObject(); // result
            }

            writer.WriteEndArray(); // results
            writer.WriteEndObject(); // run
            writer.WriteEndArray(); // runs
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static string BuildRuleId(FindingRecord finding) =>
        $"RIFFLE/{finding.Category.ToUpperInvariant()}";

    private static string MapSarifLevel(string severity) => severity switch
    {
        Severities.Critical or Severities.High => "error",
        Severities.Medium => "warning",
        _ => "note",
    };
}
