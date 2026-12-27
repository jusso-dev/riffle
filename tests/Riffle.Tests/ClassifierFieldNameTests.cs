using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>The names that people and programs give to a column or field.</summary>
public sealed class ClassifierFieldNameTests
{
    [Theory]
    [InlineData(ClassifierRuleIds.AuTfn, "123456782", "TFN|Tax File No.|Tax File #|taxFileNumber|tax_file_no|TFN_NUMBER|employeeTfn|emp_tfn|TFN (if supplied)|strTFN|T.F.N.|Tax Number|tax_no")]
    [InlineData(ClassifierRuleIds.AuMedicare, "2428778132", "Medicare|Medicare No.|MedicareNumber|medicare_card_no|patientMedicareNumber|MCARE_NO|M'care")]
    [InlineData(ClassifierRuleIds.AuDriverLicence, "12345678", "Drivers Licence No|Driver's Licence Number|driverLicenceNumber|driver_license|DL Number|dl_no|Licence No (Driver)")]
    [InlineData(ClassifierRuleIds.AuPassport, "PA1234567", "Passport|Passport No.|passportNumber|passport_no|Travel Document No")]
    [InlineData(ClassifierRuleIds.AuCrn, "204123456A", "CRN|centrelinkCrn|crn_no|Customer Reference Number")]
    [InlineData(ClassifierRuleIds.AuNdis, "430123456", "NDIS|ndisNumber|ndis_participant_number|NDIS Participant No")]
    [InlineData(ClassifierRuleIds.AuDva, "NX123456", "DVA|dvaNumber|DVA File No|Veteran File Number")]
    public void Value_IsKnownByAnyUsualName(string rule, string value, string names)
    {
        foreach (var name in names.Split('|'))
        {
            Assert.True(Holds($"id,{name}\n1,{value}\n", "people.csv"), $"{name} in a table");
            Assert.True(Holds($"[{{\"id\":1,\"{name}\":\"{value}\"}}]", "people.json"), $"{name} in a data file");
        }

        bool Holds(string text, string file) => AustralianClassifierEngine.ClassifyBuffer(Encoding.UTF8.GetBytes(text), file, null).UniqueRuleIds.Contains(rule);
    }
}
