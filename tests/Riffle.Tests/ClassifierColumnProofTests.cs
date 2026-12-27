using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Many numbers that all pass the same check say what they are, whatever the column is called.</summary>
public sealed class ClassifierColumnProofTests
{
    private static List<string> Numbers(int count, int length, Func<string, bool> isWanted, string start = "")
    {
        var random = new Random(11);
        var found = new List<string>();
        while (found.Count < count)
        {
            var number = start + string.Concat(Enumerable.Range(0, length - start.Length).Select(_ => random.Next(10)));
            if (isWanted(number)) found.Add(number);
        }

        return found;
    }

    private static IReadOnlyDictionary<string, int> Counts(string text, string name) => AustralianClassifierEngine.ClassifyBuffer(Encoding.UTF8.GetBytes(text), name, null).CountsByRule;

    private static string Rows(string first, IEnumerable<string> numbers, string row) => first + string.Concat(numbers.Select((n, i) => row.Replace("{i}", $"{i}", StringComparison.Ordinal).Replace("{n}", n, StringComparison.Ordinal) + "\n"));

    public static TheoryData<string, string, string> Layouts => new()
    {
        { "a.csv", "id,person,ref1\n", "{i},Person {i},{n}" },
        { "a.csv", "id,person,employee_no\n", "{i},Person {i},{n}" },
        { "a.csv", string.Empty, "{i},Person {i},{n}" },
        { "a.txt", string.Empty, "{i}|Person {i}|{n}" },
        { "a.txt", string.Empty, "{n}" },
        { "a.jsonl", string.Empty, "{\"id\":{i},\"ref1\":\"{n}\"}" },
        { "a.sql", string.Empty, "INSERT INTO people (id, ref1) VALUES ({i}, '{n}');" },
    };

    [Theory]
    [MemberData(nameof(Layouts))]
    public void ColumnThatAlwaysPassesTheCheck_IsKnownWhateverItsHeading(string name, string first, string row)
    {
        Assert.Equal(30, Counts(Rows(first, Numbers(30, 9, AustralianChecksums.ValidateAuTfn), row), name)[ClassifierRuleIds.AuTfn]);
        Assert.Equal(30, Counts(Rows(first, Numbers(30, 11, AustralianChecksums.ValidateAuMedicare, "2"), row), name)[ClassifierRuleIds.AuMedicare]);
    }

    [Theory]
    [MemberData(nameof(Layouts))]
    public void ColumnThatPassesByChance_IsLeftAlone(string name, string first, string row)
    {
        Assert.Empty(Counts(Rows(first, Numbers(300, 9, static _ => true), row), name));
        Assert.Empty(Counts(Rows(first, Numbers(300, 10, static _ => true, "2"), row), name));
    }

    [Fact]
    public void FillerAndMistakes_DoNotHideTheRest()
    {
        var numbers = Numbers(30, 9, AustralianChecksums.ValidateAuTfn).Concat(Enumerable.Repeat("111111111", 80)).Concat(Enumerable.Repeat("000000000", 80)).Concat(["123456789", "987654321", "123123123"]);
        Assert.Equal(30, Counts(Rows("id,person,ref1\n", numbers, "{i},Person {i},{n}"), "a.csv")[ClassifierRuleIds.AuTfn]);
        Assert.Equal(30, Counts(Rows("id,person,payroll_tax_ref\n", numbers, "{i},Person {i},{n}"), "a.csv")[ClassifierRuleIds.AuTfn]);
    }

    [Fact]
    public void FewNumbers_ProveNothing() => Assert.Empty(Counts(Rows("id,person,ref1\n", Numbers(8, 9, AustralianChecksums.ValidateAuTfn), "{i},Person {i},{n}"), "a.csv"));

    [Fact]
    public void TheSameNumberOverAndOver_ProvesNothing() => Assert.Empty(Counts(Rows("id,person,ref1\n", Enumerable.Repeat("123456782", 50), "{i},Person {i},{n}"), "a.csv"));

    [Fact]
    public void NumbersThatFollowEachOther_ProveNothing()
    {
        // The last digit of a Medicare number is not part of its check, so these ten all pass.
        var first = Numbers(1, 9, static n => AustralianChecksums.ValidateAuMedicare(n + "1"), "2")[0];
        Assert.Empty(Counts(Rows("id,person,ref1\n", Enumerable.Range(1, 9).Concat(Enumerable.Range(1, 9)).Select(i => $"{first}{i}"), "{i},Person {i},{n}"), "a.csv"));
    }
}
