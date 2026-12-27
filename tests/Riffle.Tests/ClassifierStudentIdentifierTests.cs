using Riffle.Classifiers;
using Riffle.Core.Models;
using Riffle.Core.Compliance;
using Xunit;

namespace Riffle.Tests;

public sealed class ClassifierStudentIdentifierTests
{
    private static int Count(string text, string name = "notes.txt") => AustralianClassifierEngine.ClassifyText(text, name).CountsByRule.GetValueOrDefault(ClassifierRuleIds.AuStudentId);

    /// <summary>The first two are examples that others publish. The rest are the first with a slip of the pen.</summary>
    [Theory]
    [InlineData("BNGH7C75FN", true)]
    [InlineData("223456789N", true)]
    [InlineData("BNGH7C75FM", false)]
    [InlineData("NBGH7C75FN", false)]
    [InlineData("BNGH7C57FN", false)]
    [InlineData("BNGH7C75F", false)]
    [InlineData("BNGH7C75FO", false)] // There is no letter O, because it looks like a zero.
    [InlineData("2222222222", false)]
    public void LastLetter_ChecksTheRest(string identifier, bool isValid) => Assert.Equal(isValid, AustralianChecksums.IsValidStudentIdentifier(identifier));

    [Theory]
    [InlineData("Student USI: BNGH7C75FN")]
    [InlineData("Unique Student Identifier (USI) BNGH7C75FN was verified on 3 March.")]
    [InlineData("{\"student_identifier\": \"BNGH7C75FN\"}")]
    public void Identifier_IsFoundBesideWordsThatSayWhatItIs(string text) => Assert.Equal(1, Count(text));

    [Fact]
    public void Table_IsJudgedByItsHeadings()
    {
        Assert.Equal(2, Count("Name,USI,Course\nCasey,BNGH7C75FN,CHC33021\nRobin,223456789N,CHC33021\n", "enrolments.csv"));
        Assert.Equal(0, Count("Name,Voucher,Course\nCasey,BNGH7C75FN,CHC33021\nRobin,223456789N,CHC33021\n", "vouchers.csv"));
    }

    [Theory]
    [InlineData("Order BNGH7C75FN has been sent.")]
    [InlineData("Student USI: BNGH7C75FM")]
    [InlineData("Super fund USI: BNGH7C75FN")]
    [InlineData("commit usi BNGH7C75FNX")]
    public void OtherCodes_AreNot(string text) => Assert.Equal(0, Count(text));

    [Fact]
    public void OpenListOfThem_IsAMatterForTheStudentIdentifiersAct()
    {
        static bool Applies(params string[] exposures) =>
            ComplianceCatalogue.Controls.Single(static c => c.ControlId == "STUDENT-ID-ACT-16").Applies(FindingFacts.From([ClassifierRuleIds.AuStudentId], exposures, [], null));

        Assert.True(Applies("public-bucket"));
        Assert.False(Applies());
    }
}
