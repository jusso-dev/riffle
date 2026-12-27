using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Writing about one person's health. Every person here is made up.</summary>
public sealed class ClassifierHealthRecordTests
{
    private static int Count(string text, string name = "letter.txt") => AustralianClassifierEngine.ClassifyText(text, name).CountsByRule.GetValueOrDefault(ClassifierRuleIds.HealthInformation);

    private const string Referral = """
        Dubbo Family Practice
        Re: Robin Example, DOB: 14/03/1961, 12 Sample St Dubbo

        Dear Dr Lee,
        Thank you for seeing Robin, who presents with six weeks of chest pain on exertion. Past medical history of type 2
        diabetes and hypertension. Current medications: metformin 500 mg twice daily, perindopril 5 mg.
        On examination BP 158/92. ECG normal. I would value your opinion on further investigation.
        """;

    [Fact]
    public void Letter_AboutOnePersonsHealthIsFound()
    {
        var result = AustralianClassifierEngine.ClassifyText(Referral, "referral.txt");

        Assert.Equal(1, result.CountsByRule[ClassifierRuleIds.HealthInformation]);
        var hit = result.Hits.Single(static h => h.RuleId == ClassifierRuleIds.HealthInformation);
        Assert.Equal(("[REDACTED]", Severities.High), (hit.MaskedValue, hit.Severity));
    }

    [Theory]
    [InlineData("DISCHARGE SUMMARY\nPatient: EXAMPLE, Casey   MRN: 00482913\nAdmitted with pneumonia. Treated with IV antibiotics on the ward. Chest x-ray clear at discharge. Follow-up in 2 weeks.")]
    [InlineData("Certificate of capacity\nWorker: Sam Example\nDate of birth 3 April 1984\nDiagnosis: L4/5 disc prolapse. Unfit for work until 12 May. Referred to physiotherapy.")]
    [InlineData("NDIS access request. Participant: Alex Example. Born on 2 June 2015. Alex was diagnosed with autism spectrum disorder in 2019 and requires daily support needs met. Assessed by a psychologist at the clinic.")]
    [InlineData("Client: J Example (DVA file no NX123456). She reports nightmares and low mood. History of PTSD and alcohol dependence. Prescribed sertraline 100 mg. Referred to a psychiatrist.")]
    public void CommonRecords_AreFound(string text) => Assert.Equal(1, Count(text));

    [Fact]
    public void EachPerson_CountsOnce()
    {
        var other = Referral.Replace("Robin", "Jo", StringComparison.Ordinal).Replace("14/03/1961", "02/09/1975", StringComparison.Ordinal);
        Assert.Equal(1, Count(Referral + new string('\n', 4_000) + Referral));
        Assert.Equal(2, Count(Referral + new string('\n', 4_000) + other));
    }

    [Theory]
    [InlineData("Clinical guideline. A 54-year-old man presents with chest pain. History of diabetes. Consider aspirin 300 mg, an ECG, and referral to a hospital. Review in 2 weeks.")] // Nobody in particular.
    [InlineData("Patient registration form\nName:\nDate of birth: __/__/____\nMedicare number:\nDo you have asthma, diabetes or epilepsy? Current medications:\nHave you been admitted to hospital?")]
    [InlineData("Employee: Casey Example, DOB: 14/03/1961, start date 1 July 2024. Annual leave balance 12 days. The clinic closes at 5 pm.")]
    [InlineData("Born on 14 March 1961 in Dubbo, she was a surgeon and a professor. She retired from the hospital in 2019.")]
    [InlineData("The Medicare number 2428 77910 1 is used in the examples of this guide to the payments interface. A patient has a card.")]
    public void WritingThatIsNotAHealthRecord_IsNot(string text) => Assert.Equal(0, Count(text));
}
