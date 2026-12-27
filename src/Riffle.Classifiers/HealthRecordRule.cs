using System.Text.RegularExpressions;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Classifiers;

/// <summary>
/// Finds writing about one person's health, such as a referral, a discharge summary, a medical certificate or an
/// assessment. It takes a date of birth or a health number that belongs to someone, and beside it clinical detail of
/// several kinds. Guidelines, policies and news have the detail and not the person.
/// </summary>
internal static partial class HealthRecordRule
{
    /// <summary>How much of the text on each side of the person is about them.</summary>
    private const int Near = 3_000;

    private const int MostPeople = 500;

    public static void Scan(string text, string source, List<ClassifierHit> hits)
    {
        if (!text.Holds("birth") && !text.Holds("dob") && !text.Holds("d.o.b") && !text.Holds("mrn") && !text.Holds("medicare") && !text.Holds("ndis") && !text.Holds("dva")) return;

        var people = 0;
        var clear = 0;
        foreach (Match person in Person().Matches(text))
        {
            if (person.Index < clear) continue; // Already part of the last person's record.
            if (++people > MostPeople) return;
            var start = Math.Max(0, person.Index - Near);
            var about = text.AsSpan(start, Math.Min(text.Length, person.Index + person.Length + Near) - start);
            if (!Subject().IsMatch(about)) continue;
            var (at, length) = First(Condition().EnumerateMatches(about));
            if (length == 0) (at, length) = First(Diagnosis().EnumerateMatches(about));
            if (length == 0) continue;
            var kinds = 1 + (Medicine().IsMatch(about) ? 1 : 0) + (Care().IsMatch(about) ? 1 : 0) + (Finding().IsMatch(about) ? 1 : 0) + (Capacity().IsMatch(about) ? 1 : 0);
            if (kinds < 3) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.HealthInformation,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.HealthInformation),
                Category: "pii",
                Severity: Severities.High,
                Confidence: "medium",
                MaskedValue: "[REDACTED]",
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.HealthInformation, string.Concat(person.Groups["value"].Value.Where(char.IsLetterOrDigit)).ToLowerInvariant()),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: start + at,
                OffsetEnd: start + at + length));
            clear = person.Index + person.Length + (Near / 6);
        }
    }

    private static (int At, int Length) First(Regex.ValueMatchEnumerator matches)
    {
        foreach (var match in matches) return (match.Index, match.Length);
        return default;
    }

    /// <summary>A date of birth, or a number that a health service gives to one person.</summary>
    [GeneratedRegex(@"\b(?:dob|d\.o\.b\.?|date of birth|birth date|born(?: on)?)\s{0,3}[:\-]?\s{0,3}(?<value>\d{1,4}[/\-. ](?:\d{1,2}|[a-z]{3,9})[/\-. ,]{1,2}\d{2,4})\b|\b(?:mrn|ur(?: ?number| ?no\.?|n)|medicare (?:card )?(?:no\.?|number)|ndis (?:participant )?(?:no\.?|number)|dva (?:file )?(?:no\.?|number))\s{0,3}[:#\-]?\s{0,3}(?<value>[a-z]{0,4}\d[\d ]{4,14}\d)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Person();

    /// <summary>Words that say the text is about one person, and not about people in general.</summary>
    [GeneratedRegex(@"\b(?:patient|client|resident|participant|claimant|worker|veteran|child|applicant|employee|re|name|surname)\b[^\S\n]{0,3}(?:name|details)?[^\S\n]{0,3}[:\-]|\b(?:the patient|this patient|mr|mrs|ms|miss|master|he|she|they) (?:is|was|has|had|presents?|presented|reports?|reported|denies|complains|attended|remains?|will|requires?|suffers|underwent)\b|\b\d{1,3}[- ]years?[- ]old (?:man|woman|male|female|boy|girl|person|lady|gentleman)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Subject();

    [GeneratedRegex(@"\b(?:diagnos(?:is|es|ed)|past (?:medical|psychiatric) history|medical history|history of|presenting (?:complaint|problem)|presents? with|presented with|suffer(?:s|ing) from|impression:|clinical (?:notes|impression|summary)|comorbidit)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Diagnosis();

    [GeneratedRegex(@"\b(?:diabet(?:es|ic)|hypertension|asthma|copd|emphysema|depressi(?:on|ve disorder)|anxiety(?: disorder)?|schizophreni|bipolar|ptsd|post[- ]traumatic|psychosis|psychotic|suicid|self[- ]harm|cancer|carcinoma|melanoma|lymphoma|leuka?emia|tumou?r|metasta|hiv|hepatitis|chlamydia|syphilis|gonorrh|epilep|seizures?|dementia|alzheimer|parkinson|multiple sclerosis|pregnan(?:t|cy)|miscarriage|termination of pregnancy|stroke|myocardial|angina|atrial fibrillation|heart failure|fracture|arthritis|autis(?:m|tic)|adhd|intellectual disability|cerebral palsy|cirrhosis|kidney disease|renal failure|alcohol (?:use|dependence|abuse)|substance (?:use|abuse)|opioid|eating disorder|anorexia|bulimia|pneumonia|sepsis|cellulitis|lumbar|disc prolapse|rotator cuff|concussion)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Condition();

    [GeneratedRegex(@"\b\d+(?:\.\d+)? ?(?:mg|mcg|µg|micrograms?|milligrams?)\b|\b(?:prescribed|medications?:|current medications?|commenced on|tablets?|capsules?|insulin|metformin|sertraline|oxycodone|panadol|paracetamol|ibuprofen|antibiotics?|antidepressants?|chemotherapy|radiotherapy|vaccinated|allergic to|nkda|no known (?:drug )?allergies|allergies:)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Medicine();

    [GeneratedRegex(@"\b(?:discharge summary|referral|referred (?:to|by|for)|admitted (?:to|with|on)|date of admission|hospital|emergency department|outpatient|inpatient|clinic|general practitioner|treating (?:doctor|practitioner|specialist|gp)|specialist|surgeon|surgery|psychiatrist|psychologist|physiotherap|occupational therap|midwife|provider (?:no|number)|ward)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Care();

    [GeneratedRegex(@"\b(?:bp|blood pressure)\b[^\n]{0,12}\d{2,3} ?/ ?\d{2,3}|\b(?:blood pressure|blood tests?|pathology|biopsy|ultrasound|x-?rays?|ct scan|mri|ecg|eeg|hba1c|bmi|on examination|symptoms?|vital signs|test results?|prognosis|mental state examination|k10|gcs)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Finding();

    [GeneratedRegex(@"\b(?:medical certificate|certificate of capacity|(?:un)?fit for (?:work|duty|duties)|capacity (?:for|to) work|functional capacity|workers'? compensation|impairment|treatment plan|care plan|support needs|follow[- ]up (?:in|with|appointment)|review in \d+)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Capacity();
}
