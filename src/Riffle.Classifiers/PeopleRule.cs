using System.Text.RegularExpressions;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Classifiers;

/// <summary>
/// Finds lists of people: customers, patients, staff or members, with how to reach them or facts about their
/// health. None of it has a check digit, so the headings must say what each value is, the values must look
/// right, and there must be enough different people that it is a list and not a signature.
/// </summary>
internal static partial class PeopleRule
{
    /// <summary>Fewer people than this is a contact card or a footer.</summary>
    private const int FewestContacts = 10;

    /// <summary>Health information says more about each person, so a short list matters too.</summary>
    private const int FewestPatients = 3;

    /// <summary>The same goes for the other things that the Privacy Act calls sensitive.</summary>
    private const int FewestDescribed = 3;

    private const int LongestHeading = 160;

    private enum Field { Other, Name, PersonName, Email, Phone, Birth, Address, PersonNumber, Health, Sensitive }

    private readonly record struct Cell(Field Field, int Start, int Length);

    public static void Scan(string text, string source, List<ClassifierHit> hits)
    {
        var fields = new Dictionary<string, Field>(StringComparer.Ordinal);
        var lookup = fields.GetAlternateLookup<ReadOnlySpan<char>>();
        var contacts = new Dictionary<string, Cell>(StringComparer.OrdinalIgnoreCase);
        var patients = new Dictionary<string, Cell>(StringComparer.OrdinalIgnoreCase);
        var described = new Dictionary<string, Cell>(StringComparer.OrdinalIgnoreCase);
        var record = new List<Cell>();

        // A table has a row on each line. Other data has a value on each line, and a heading seen again starts the next record.
        var hasRows = source.EndsWith("csv:rows", StringComparison.Ordinal);
        for (var lineStart = 0; lineStart < text.Length;)
        {
            var lineEnd = text.IndexOf('\n', lineStart);
            if (lineEnd < 0) lineEnd = text.Length;
            for (var at = lineStart; at < lineEnd;)
            {
                var end = hasRows ? text.IndexOf(" ; ", at, lineEnd - at, StringComparison.Ordinal) : -1;
                if (end < 0) end = lineEnd;
                AddCell(at, end);
                at = end + 3;
            }

            if (hasRows) EndRecord();
            lineStart = lineEnd + 1;
        }

        EndRecord();
        if (contacts.Count >= FewestContacts) Report(contacts, ClassifierRuleIds.ContactDetails, Severities.Medium);
        if (patients.Count >= FewestPatients) Report(patients, ClassifierRuleIds.HealthInformation, Severities.High);
        if (described.Count >= FewestDescribed) Report(described, ClassifierRuleIds.SensitiveInformation, Severities.High);

        void AddCell(int start, int end)
        {
            var colon = text.AsSpan(start, end - start).IndexOfAny(':', '=');
            if (colon <= 0 || colon > LongestHeading) return;
            var heading = text.AsSpan(start, colon);
            if (!lookup.TryGetValue(heading, out var field)) lookup[heading] = field = FieldOf(heading.ToString());
            if (field == Field.Other) return;
            var from = start + colon + 1;
            while (from < end && char.IsWhiteSpace(text[from])) from++;
            while (end > from && char.IsWhiteSpace(text[end - 1])) end--;
            if (!Fits(field, text.AsSpan(from, end - from))) return;
            if (!hasRows && record.Exists(c => c.Field == field)) EndRecord();
            record.Add(new Cell(field, from, end - from));
        }

        void EndRecord()
        {
            if (record.Count > 1)
            {
                var kinds = record.Select(static c => c.Field is Field.PersonName ? Field.Name : c.Field).Distinct().Count(static f => f is Field.Name or Field.Email or Field.Phone or Field.Birth or Field.Address);
                var who = Best(Field.Email) ?? Best(Field.Phone) ?? Best(Field.PersonNumber) ?? Best(Field.PersonName) ?? Best(Field.Name);
                if (who is { } person)
                {
                    // An email address, a phone number or a name, whichever says best who it is. Two people can share a name.
                    var isName = person.Field is Field.Name or Field.PersonName;
                    var key = string.Join('|', record.Where(c => c.Field == person.Field || (isName && c.Field == Field.Birth)).Select(c => text.Substring(c.Start, c.Length)));
                    if (kinds >= 2) contacts.TryAdd(key, person);
                    var isPerson = person.Field != Field.Name || Best(Field.Birth) is not null;
                    if (isPerson && Best(Field.Health) is { } health) patients.TryAdd(key, health);
                    if (isPerson && Best(Field.Sensitive) is { } sensitive) described.TryAdd(key, sensitive);
                }
            }

            record.Clear();
        }

        Cell? Best(Field field) => record.FindIndex(c => c.Field == field) is >= 0 and var i ? record[i] : null;

        void Report(Dictionary<string, Cell> people, string rule, string severity)
        {
            foreach (var (person, cell) in people)
            {
                hits.Add(new ClassifierHit(
                    RuleId: rule,
                    RuleName: ClassifierRuleIds.Label(rule),
                    Category: "pii",
                    Severity: severity,
                    Confidence: "high",
                    MaskedValue: rule is ClassifierRuleIds.HealthInformation or ClassifierRuleIds.SensitiveInformation ? "[REDACTED]" : SecurityHelpers.MaskSensitiveValue(text.Substring(cell.Start, cell.Length)),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(rule, person.ToLowerInvariant()),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: cell.Start,
                    OffsetEnd: cell.Start + cell.Length));
            }
        }
    }

    /// <summary>What a heading says is under it. "dateOfBirth", "date_of_birth" and "DOB" all mean the same.</summary>
    private static Field FieldOf(string heading)
    {
        var words = Camel().Replace(heading, " ").Replace('_', ' ').Replace('-', ' ').Replace('.', ' ').Trim().ToLowerInvariant();
        if (NotAPerson().IsMatch(words)) return Field.Other;
        if (HealthHeading().IsMatch(words)) return Field.Health;
        if (SensitiveHeading().IsMatch(words)) return Field.Sensitive;
        if (EmailHeading().IsMatch(words)) return Field.Email;
        if (BirthHeading().IsMatch(words)) return Field.Birth;
        if (PhoneHeading().IsMatch(words)) return Field.Phone;
        if (AddressHeading().IsMatch(words)) return Field.Address;
        if (PersonNumberHeading().IsMatch(words)) return Field.PersonNumber;
        if (PersonNameHeading().IsMatch(words)) return Field.PersonName;
        return NameHeading().IsMatch(words) ? Field.Name : Field.Other;
    }

    /// <summary>Whether a value is of the kind its heading claims, so that empty and made-up columns do not count.</summary>
    private static bool Fits(Field field, ReadOnlySpan<char> value)
    {
        if (value.Length > 400 || value.Length < (field == Field.Sensitive ? 1 : 2)) return false; // "Y" is an answer.
        switch (field)
        {
            case Field.Email:
                return EmailValue().IsMatch(value) && !SampleEmail().IsMatch(value);
            case Field.Phone:
                var digits = 0;
                foreach (var c in value)
                {
                    if (char.IsAsciiDigit(c)) digits++;
                    else if (c is not (' ' or '+' or '-' or '(' or ')' or '.' or '/')) return false;
                }

                return digits is >= 8 and <= 15;
            case Field.Birth:
                return DateValue().IsMatch(value);
            case Field.Address:
                return StreetValue().IsMatch(value) && !value.Contains('@') && !value.Contains("://", StringComparison.Ordinal);
            case Field.Health:
                return !NothingToSay().IsMatch(value);
            case Field.Sensitive:
                return !NothingSaid().IsMatch(value);
            case Field.PersonNumber:
                return value.ContainsAnyInRange('0', '9');
            default:
                var letters = 0;
                foreach (var c in value)
                {
                    if (char.IsLetter(c)) letters++;
                    else if (char.IsAsciiDigit(c) || c is '@' or '/' or '\\' or '{' or '<' or '$') return false;
                }

                return letters >= 2;
        }
    }

    [GeneratedRegex(@"(?<=[\p{Ll}\d])(?=\p{Lu})", RegexOptions.CultureInvariant)]
    private static partial Regex Camel();

    /// <summary>Things that have names and addresses of their own, and people who chose to sign their work.</summary>
    [GeneratedRegex(@"\b(?:file|folder|host|server|domain|table|column|field|product|item|package|class|method|function|module|event|company|business|organi[sz]ation|vendor|supplier|brand|model|project|repo(?:sitory)?|branch|bucket|image|service|app|application|device|network|interface|variable|key|tag|label|template|script|job|task|team|group|role|school|ip|mac|web|url|wallet|memory|contract|sender|from|reply|noreply|support|system)\s*(?:name|e ?mail|address|phone)\b|\b(?:user|login|display|screen|nick|account)\s*names?\b|\b(?:contributor|maintainer|author|committer|developer)s?\b", RegexOptions.CultureInvariant)]
    private static partial Regex NotAPerson();

    [GeneratedRegex(@"\be ?mail\b|^mail$", RegexOptions.CultureInvariant)]
    private static partial Regex EmailHeading();

    [GeneratedRegex(@"\b(?:phone|mobile|telephone|tel|cell|cellphone|handphone)\b|\bphone(?:no|num|number)\b|\bcontact (?:no|num|number)\b", RegexOptions.CultureInvariant)]
    private static partial Regex PhoneHeading();

    [GeneratedRegex(@"\b(?:dob|d o b|bday|birthday|birth ?date|date of birth|born)\b", RegexOptions.CultureInvariant)]
    private static partial Regex BirthHeading();

    [GeneratedRegex(@"\b(?:address|addr|adr|street)\b", RegexOptions.CultureInvariant)]
    private static partial Regex AddressHeading();

    [GeneratedRegex(@"\b(?:patient|client|member|participant|resident|student|employee|staff|customer|claimant|carer)s? (?:id|no|num|number|ref|code)$|\b(?:mrn|urn|ur number)$", RegexOptions.CultureInvariant)]
    private static partial Regex PersonNumberHeading();

    [GeneratedRegex(@"\b(?:first|given|last|family|middle|preferred|maiden|legal|full|patient|client|customer|member|participant|resident|student|employee|staff|person|applicant|claimant|carer|guardian|parent)s? ?names?\b|\b(?:surname|firstname|lastname|fullname|givenname)$|\b(?:patient|resident|participant|claimant)s?$", RegexOptions.CultureInvariant)]
    private static partial Regex PersonNameHeading();

    [GeneratedRegex(@"\b(?:name|names|fn|cn|contact)$", RegexOptions.CultureInvariant)]
    private static partial Regex NameHeading();

    [GeneratedRegex(@"\b(?:diagnos[ie]s|diagnosed with|medical (?:conditions?|history|notes?|record|treatment|certificate)|health (?:conditions?|issues?|notes?|history)|medications?|prescriptions?|prescribed|allerg(?:y|ies)|disabilit(?:y|ies)|mental health|blood (?:type|group)|pregnan(?:t|cy)|hiv(?: status)?|clinical notes?|pathology|(?:blood|lab|medical) (?:test )?results?|immuni[sz]ations?|vaccinations?|icd(?: ?10)?(?: code)?|injur(?:y|ies)|illness)\b", RegexOptions.CultureInvariant)]
    private static partial Regex HealthHeading();

    /// <summary>
    /// Racial or ethnic origin, political opinions and membership, religious and philosophical beliefs, union
    /// membership, sexual orientation, and criminal record, as section 6 of the Privacy Act has them.
    /// </summary>
    [GeneratedRegex(@"\b(?:ethnicity|ethnic (?:origin|background|group)|race(?: or | and | ?/ ?| )ethnicity|racial (?:origin|background)|aboriginal|torres strait|indigenous|atsi|first nations|religions?|religious (?:beliefs?|affiliation|denomination)|faith|political (?:party|affiliation|opinions?|views?|membership)|(?:trade )?union (?:member(?:ship)?|name)|sexual(?:ity| orientation| preference)|lgbt\w*|criminal (?:records?|history|convictions?|offences?)|convictions?|police check (?:results?|outcome))\b", RegexOptions.CultureInvariant)]
    private static partial Regex SensitiveHeading();

    [GeneratedRegex(@"\A(?:mailto:)?[^\s@<>""']{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}\z", RegexOptions.CultureInvariant)]
    private static partial Regex EmailValue();

    /// <summary>Domains kept for examples, so what is there is made up.</summary>
    [GeneratedRegex(@"@(?:[a-z0-9.\-]+\.)?(?:example(?:\.(?:com|org|net))?|test|invalid|localhost|(?:test|sample|dummy|fake)\.com)\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SampleEmail();

    [GeneratedRegex(@"\A(?:\d{1,4}[/\-. ]{1,2}(?:\d{1,2}|[A-Za-z]{3,9})[/\-. ,]{1,2}\d{1,4}|(?:19|20)\d{6}|[A-Za-z]{3,9} \d{1,2},? \d{4})\b", RegexOptions.CultureInvariant)]
    private static partial Regex DateValue();

    [GeneratedRegex(@"\d.*\p{L}{3}|\bPO Box\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StreetValue();

    /// <summary>A blank, or a refusal to say. Here "yes" says a good deal, and "no" says little.</summary>
    [GeneratedRegex(@"\A(?:no|n|none|nil|n/?a|not (?:applicable|known|stated|specified|provided|disclosed|recorded|answered)|unknown|null|false|0|-+|\?+|tbc|tba|(?:prefer|would rather) not to (?:say|answer|disclose)|declined.*|neither.*|clear|no .*)\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NothingSaid();

    [GeneratedRegex(@"\A(?:no|none|nil|n/?a|not applicable|not known|unknown|no known.*|null|false|true|yes|0|1|-+|\?+|tbc|tba|normal|negative)\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NothingToSay();
}
