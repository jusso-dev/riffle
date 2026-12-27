using System.Text;
using System.Text.RegularExpressions;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// Numbers as they appear in the letters, forms and exports of an ordinary organisation. One in eleven sets of
/// nine digits passes for a tax file number, so each way of writing them is tried with many numbers.
/// </summary>
public sealed class ClassifierBusinessTests
{
    private readonly Random _random = new(20261227);

    /// <summary>Numbers that are something else. Each "#" is a digit.</summary>
    private static readonly string[] OtherNumbers =
    [
        "Order #########", "Order no. ### ### ###", "Invoice ######### is overdue", "Invoice number: ### ### ###", "Tracking number #############",
        "Your parcel ### ### ### ### is on its way", "Case ######### was closed", "Claim number: #########", "Policy number ### ### ###", "Job ### ### ###",
        "Asset tag #########", "Serial number ############", "Batch ### ### ###", "Purchase order ##########", "Meter reading ### ### ### kWh", "NMI ##########",
        "Property number: ### ### ###", "Receipt no ### ### ###", "Quote ### ### ###", "Barcode #############", "ISBN 978-#-###-#####-#", "IMEI ###############",
        "Total of ### ### ### dollars", "Revenue was $###,###,###", "Population ### ### ###", "Grant ID ### ### ###", "Project code ### ### ###", "Vendor ##########",
        "Staff number ########", "Customer number ### ### ###", "Customer ID: #########", "Membership ### ### ###", "Library card ##############", "Phone 04## ### ###",
        "Call 02 #### ####", "Room ### ### ###", "GPS -33.######, 151.######", "BPAY biller ###### ref ##########", "SKU ### ### ###", "Part ###-###-###",
        "Model ####-#####-#", "Card ending ####", "Loyalty card ################", "Contract ### ### ###", "File reference ###/####/######", "Container ABCU #######",
        "VIN 6T1BF3EK#0X######", "Permit ### ### ###", "Timestamp ##########", "Epoch #############", "Payroll run ### ### ###", "Payroll batch #########",
        "Medicare levy ### ### ###", "Tax invoice number #########", "ATO receipt ### ### ###", "Visa application fee $#,###", "NDIS plan budget ### ### ###",
        "NDIS support item ##_###_####_#_#", "Driver ID ########", "Files d######-### and d#####-###",
    ];

    private static readonly string[] OtherColumns =
    [
        "order_no", "invoice_number", "tracking", "claim_no", "policy_no", "job_id", "serial", "batch_id", "customer_id", "customer_number", "member_no", "reference", "sku",
        "barcode", "case_id", "employee_id", "payment_ref", "payroll_id", "payroll_run", "tax_code", "tax_amount", "tax_invoice", "medicare_levy", "super_amount", "licence_fee",
        "visa_fee", "account_id", "contract_id", "card_id", "amount", "balance", "postcode", "id", "number", "code", "value", "provider_id", "driver_id",
    ];

    [Fact]
    public void NumbersThatAreSomethingElse_AreLeftAlone()
    {
        var alarms = new List<string>();
        foreach (var sentence in OtherNumbers)
        {
            for (var i = 0; i < 40; i++) Note(sentence, $"Hi team,\n\nThanks for your message last week.\n{Fill(sentence)}.\nPlease reply before Friday.\n\nKind regards,\nCasey\n", "mail.txt");
        }

        foreach (var heading in OtherColumns)
        {
            foreach (var length in new[] { 8, 9, 10, 11, 16 }) Note(heading, $"name,{heading},status\n{string.Concat(Enumerable.Range(0, 40).Select(i => $"Item {i},{Digits(length)},open\n"))}", "export.csv");
        }

        Assert.True(alarms.Count == 0, $"{alarms.Count} false alarms: {string.Join("; ", alarms.Distinct())}");

        void Note(string what, string text, string file)
        {
            foreach (var kind in AustralianClassifierEngine.ClassifyText(text, file).UniqueRuleIds) alarms.Add($"{what} as {kind}");
        }
    }

    public static TheoryData<string, string, string[]> RealNumbers => new()
    {
        {
            ClassifierRuleIds.AuTfn, "3-3-3",
            [
                "TFN @", "TFN: @", "TFN-@", "My TFN is @", "tfn=@", "Tax file number @", "Tax file no. @", "Tax File Number (TFN): @", "The TFN for Jane is @.", "Jane Smith's tax file number is @",
                "New starter: Jane Smith, DOB 1/2/1990, TFN @", "Payroll needs TFN @ by Friday", "TFN Declaration\nName: Jane\n@", "Employee ID 4432 TFN @", "Invoice 4432, TFN @",
                "Customer number 77, tax file number @", "Jane Smith @", "Hi, it is @ thanks", "@", "Smith, Jane: @", "Client Jane Smith @", "Staff: Jane Smith - @",
            ]
        },
        { ClassifierRuleIds.AuTfn, "9", ["TFN @", "TFN: @", "tfn=@", "Tax file number @", "Payroll needs TFN @ by Friday", "TFN Declaration\nName: Jane\n@", "Invoice 4432, TFN @", "Customer number 77, tax file number @"] },
        { ClassifierRuleIds.AuMedicare, "4-5-1", ["Medicare @", "Medicare number: @", "Medicare card no @", "My medicare is @ ref 1", "Medicare Card Number @ IRN 2 expiry 02/28", "Jane Smith @", "@"] },
        { ClassifierRuleIds.AuMedicare, "10", ["Medicare @", "Medicare number: @", "Patient Jane, Medicare: @"] },
        { ClassifierRuleIds.PaymentCardLuhn, "4-4-4-4", ["Card number @", "Visa @ exp 12/28", "Please charge my card @ for the deposit", "CC @ exp 01/29", "Card no. @ Name J SMITH", "@ exp 12/28"] },
        { ClassifierRuleIds.PaymentCardLuhn, "16", ["Card number @", "Mastercard: @", "Credit card @, CVV 123"] },
        { ClassifierRuleIds.AuAbn, "2-3-3-3", ["ABN @", "ABN: @", "Trading as Widgets (ABN @)"] },
    };

    [Theory]
    [MemberData(nameof(RealNumbers))]
    public void RealNumbers_AreFoundHoweverTheyAreWritten(string kind, string spacing, string[] sentences)
    {
        var missed = sentences.Where(s => Enumerable.Range(0, 20).Any(_ => !Finds(kind, $"Hi,\n{s.Replace("@", Spaced(Real(kind), spacing), StringComparison.Ordinal)}\nThanks", "mail.txt", 1)));
        Assert.Empty(missed);
    }

    [Theory]
    [InlineData(ClassifierRuleIds.AuTfn, "tfn", "tax_file_number", "TaxFileNumber", "Tax File No", "employee_tfn", "payroll_tax_file")]
    [InlineData(ClassifierRuleIds.AuMedicare, "medicare", "medicare_no", "MedicareNumber", "medicare card")]
    [InlineData(ClassifierRuleIds.PaymentCardLuhn, "card_number", "card", "credit_card", "pan", "cc_number")]
    public void ColumnOfRealNumbers_IsFoundWhateverItsHeading(string kind, params string[] headings)
    {
        foreach (var heading in headings)
        {
            foreach (var rows in new[] { 1, 5, 60 })
            {
                Assert.True(Finds(kind, $"name,{heading}\n{string.Concat(Enumerable.Range(0, rows).Select(i => $"Jane {i},{Real(kind)}\n"))}", "staff.csv", rows), $"{heading}, {rows} rows");
            }
        }

        // A few that were typed wrongly do not hide the rest.
        Assert.True(Finds(kind, $"name,{headings[0]}\n{string.Concat(Enumerable.Range(0, 60).Select(i => $"Jane {i},{(i % 5 == 0 ? "1" + Real(kind)[1..] : Real(kind))}\n"))}", "staff.csv", 45));
    }

    private static bool Finds(string kind, string text, string file, int atLeast) => AustralianClassifierEngine.ClassifyText(text, file).CountsByRule.GetValueOrDefault(kind) >= atLeast;

    private string Digits(int count) => string.Concat(Enumerable.Range(0, count).Select(i => (char)('0' + _random.Next(i == 0 ? 1 : 0, 10))));

    private string Fill(string sentence) => Regex.Replace(sentence, "#+", m => Digits(m.Length));

    /// <summary>A number of this kind with a correct check digit. It belongs to no one that Riffle knows of.</summary>
    private string Real(string kind)
    {
        (Func<string> Make, Func<string, bool> IsReal) number = kind switch
        {
            ClassifierRuleIds.AuTfn => (() => Digits(9), AustralianChecksums.ValidateAuTfn),
            ClassifierRuleIds.AuMedicare => (() => $"{_random.Next(2, 7)}{Digits(10)[1..]}", AustralianChecksums.ValidateAuMedicare),
            ClassifierRuleIds.AuAbn => (() => Digits(11), AustralianChecksums.ValidateAuAbn),
            _ => (() => _random.Next(2) == 0 ? $"4{Digits(16)[1..]}" : $"5{_random.Next(1, 6)}{Digits(15)[1..]}", AustralianChecksums.ValidateLuhn),
        };
        while (true)
        {
            if (number.Make() is var made && number.IsReal(made)) return made;
        }
    }

    private static string Spaced(string number, string spacing)
    {
        var text = new StringBuilder();
        var at = 0;
        foreach (var part in spacing.Split('-').Select(int.Parse))
        {
            if (at > 0) text.Append(' ');
            text.Append(number.AsSpan(at, part));
            at += part;
        }

        return text.ToString();
    }
}
