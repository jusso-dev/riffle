using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// The ways people really write sensitive data down, and the everyday text that only looks like it. A miss
/// leaves data unprotected, and a false alarm teaches people to ignore Riffle, so both are kept here.
/// Every number is made up, with a correct check digit.
/// </summary>
public sealed class ClassifierAccuracyTests
{
    private const string Tfn = ClassifierRuleIds.AuTfn, Medicare = ClassifierRuleIds.AuMedicare, Bank = ClassifierRuleIds.AuBsbAccount, Licence = ClassifierRuleIds.AuDriverLicence;
    private const string Card = ClassifierRuleIds.PaymentCardLuhn, Password = ClassifierRuleIds.SecretPassword, Key = ClassifierRuleIds.SecretSaasApiToken, Abn = ClassifierRuleIds.AuAbn;

    [Theory]
    // Letters, chats and forms.
    [InlineData("letter.txt", "I confirm that my tax file number is 123 456 782 as requested.", Tfn)]
    [InlineData("letter.txt", "TFN - 123-456-782", Tfn)]
    [InlineData("form.txt", "Tax file number\n123456782\nDate of birth\n01/02/1980", Tfn)]
    [InlineData("form.txt", "1 What is your tax file number (TFN)?\n1 2 3 4 5 6 7 8 2\n", Tfn)]
    [InlineData("form.txt", "TFN | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 2 |", Tfn)]
    [InlineData("chat.txt", "[10:02] mina: whats your tfn\n[10:03] oli: 123 456 782\n", Tfn)]
    [InlineData("card.txt", "Medicare: 2428 77813 2 / 1", Medicare)]
    [InlineData("licence.txt", "NSW Driver Licence No: 12345678  Class C", Licence)]
    // Bank details, in every order.
    [InlineData("pay.txt", "Account name: Mina Lee\nBSB: 062-000\nAccount number: 1234 5678", Bank)]
    [InlineData("pay.txt", "Account number 12345678, BSB 062-000", Bank)]
    [InlineData("pay.txt", "BSB 062000 A/C 12345678", Bank)]
    [InlineData("pay.txt", "BSB: 062-000 Acct No. 12345678 $1,500.00", Bank)]
    [InlineData("pay.txt", "Please pay CBA 062-000 12345678", Bank)]
    [InlineData("pay.yaml", "payee:\n  bsb: 062-000\n  name: Mina Lee\n  account_number: 12345678\n", Bank)]
    [InlineData("pay.csv", "Account Name,BSB,Account\nMina,062-000,1234 5678\n", Bank)]
    [InlineData("wages.aba", "0                 01CBA       ACME PTY LTD              301500PAYROLL     261226\n1062-000 12345678 530000250000Mina Lee                        WAGES 26 DEC      062-000 87654321ACME\n", Bank)]
    // Tables that read down.
    [InlineData("staff.csv", "emp_no,name,TFN\n1,Mina,123456782\n", Tfn)]
    [InlineData("staff.csv", "name,drivers_licence_number,licence_state\nMina,012345678,VIC\n", Licence)]
    [InlineData("staff.csv", "name,DriverLicenceNo,State\nMina,12345678,NSW\n", Licence)]
    // And tables that read across, with a label beside each value.
    [InlineData("form.csv", "Field,Value\nName,Mina Lee\nTax file number,123456782\n", Tfn)]
    [InlineData("form.csv", "Name,Mina Lee,BSB,062-000\nStart date,1 July,Account number,12345678\n", Bank)]
    [InlineData("form.tsv", "Medicare number\t2428778132\nName\tMina Lee\n", Medicare)]
    [InlineData("form.html", "<table><tr><td>Tax file number</td><td>123456782</td></tr><tr><td>Name</td><td>Mina</td></tr></table>", Tfn)]
    [InlineData("form.md", "| Item | Detail |\n|---|---|\n| Password | Tr0ub4dor3xyz |\n", Password)]
    // Health messages and answers kept beside their questions.
    [InlineData("result.hl7", "MSH|^~\\&|LAB|HOSP|||202612260900||ORU^R01|1|P|2.4\nPID|1||2428778132^^^AUSHIC^MC||LEE^MINA||19800201|F\n", Medicare)]
    [InlineData("patient.json", """{"resourceType":"Patient","identifier":[{"system":"http://ns.electronichealth.net.au/id/medicare-number","value":"2428778132"}]}""", Medicare)]
    [InlineData("patient.xml", """<Patient><identifier><system value="http://ns.electronichealth.net.au/id/medicare-number"/><value value="2428778132"/></identifier></Patient>""", Medicare)]
    [InlineData("answers.json", """[{"question":"What is your tax file number?","answer":"123456782"}]""", Tfn)]
    [InlineData("answers.json", """{"items":[{"text":"Your TFN","answer":[{"valueString":"123456782"}]}]}""", Tfn)]
    // Passwords and keys.
    [InlineData(".env", "DB_PASSWORD=Tr0ub4dor3xyz\n", Password)]
    [InlineData("app.yaml", "database:\n  host: db.internal\n  password: Tr0ub4dor&3xyz\n", Password)]
    [InlineData("app.json", """{"db":{"password":"Tr0ub4dor(3)xyz"}}""", Password)]
    [InlineData("web.config", """<configuration><appSettings><add key="AdminPassword" value="Tr0ub4dor3xyz" /></appSettings></configuration>""", Password)]
    [InlineData("users.csv", "user,password\nmina,Tr0ub4dor3xyz\n", Password)]
    [InlineData("notes.txt", "Login: svc-pay\nPassword: Tr0ub4dor3xyz", Password)]
    [InlineData("notes.txt", "The wifi password is Tr0ub4dor3xyz.", Password)]
    [InlineData("job.py", "pwd = 'Tr0ub4dor3xyz'", Password)]
    [InlineData("job.sh", "mysqldump -u root -pTr0ub4dor3xyz pay > out.sql", Password)]
    [InlineData("job.sh", "curl -s -u svc:Tr0ub4dor3xyz https://api.example.gov.au/", Password)]
    [InlineData(".env", "ACME_API_KEY=9f8e7d6c5b4a3210fedcba9876543211\n", Key)]
    [InlineData(".env", "CLIENT_SECRET=aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA\n", Key)]
    [InlineData("order.txt", "Card number: 4539 5787 6362 1486 Exp 09/28", Card)]
    [InlineData("dump.txt", "4539578763621486\n4485275742308327\n4916592289993918\n", Card)] // Nothing says what these are, but every one of them is a card.
    public void FindsWhatPeopleWrite(string file, string text, string expected) =>
        Assert.Contains(expected, AustralianClassifierEngine.ClassifyText(text, file).UniqueRuleIds);

    [Theory]
    [InlineData("help.txt", "Do not send your tax file number by email. Call 131 450 677 for help.")]
    [InlineData("help.txt", "A tax file number has 9 digits, for example 123 456 789.")]
    [InlineData("phones.txt", "Call 02 6123 4567 or 0412 345 678 or 1300 975 707. Fax 02 9876 5432.")]
    [InlineData("orders.csv", "order_id,qty,sku\n123456782,1,2428778132\n")]
    [InlineData("versions.js", "chrome:\"7 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124\"")]
    [InlineData("post.txt", "Your parcel 4539578763621486 is on its way. Track it online.")]
    [InlineData("numbers.txt", "2238000000000000 4539578763621486 4539578763621487 5235721433019914 5235721433019915 6011000000000001 4485275742308328")]
    [InlineData("stripe.md", "Use the test card 4242 4242 4242 4242 with any future date.")]
    [InlineData("device.txt", "IMEI 490154203237518 registered")]
    [InlineData("software.txt", "Software licence number 12345678. Licence key: ABCD-1234")]
    [InlineData("trades.txt", "Builder licence no. 12345678, NSW")]
    [InlineData("totals.csv", "invoice,account,total\n10023,400123,550.00\n")]
    [InlineData("phone.txt", "Branch 062-000 closed. Order 12345678 shipped.")]
    [InlineData("policy.txt", "Password policy: 12 characters. Passwords expire 2026-12-31. Reset your password: https://example.gov.au/reset2")]
    [InlineData("messages.json", """{"password":"Password","password_hint":"At least 8 characters","passwordRequired":"Your password is required"}""")]
    [InlineData("form.tsx", "const password = form.password1; const pwd = getPassword(user1); password = args[1]; <input type=\"password\" name=\"password1\"/>")]
    [InlineData("app.yaml", "password: ${DB_PASSWORD}\npassword: {{ vault_pw_1 }}\npassword: vault:secret/data/db1#pw\npassword: ENC[AES256_GCM,data:x1]\npassword: /run/secrets/db1\n")]
    [InlineData("users.csv", "user,password_hash,password\nmina,5f4dcc3b5aa765d61d8327deb882cf99,$2b$12$abcdefghijklmnopqrstuv1\n")]
    [InlineData(".env.example", "DB_PASSWORD=changeme\nAPI_KEY=your-api-key-here\nSECRET=${SECRET}\nPWD=/home/mina1\n")]
    [InlineData("keys.env", "STRIPE_API_KEY=sk_t" + "est_4eC39HqLyjWDarjtT1zdp7dc\nSITE_PUBLIC_API_KEY=9f8e7d6c5b4a3210fedcba9876543211\nCACHE_ACCESS_KEY=customer_orders_by_date_1\n")]
    public void IgnoresWhatOnlyLooksLikeIt(string file, string text)
    {
        var result = AustralianClassifierEngine.ClassifyText(text, file);
        Assert.True(result.Hits.Count == 0, string.Join(", ", result.Hits.Select(static h => $"{h.RuleName} {h.MaskedValue}")));
    }

    /// <summary>What is found never shows a password, and says which rule knew the most about it.</summary>
    [Fact]
    public void ThePasswordIsHiddenAndTheMostPreciseRuleWins()
    {
        var plain = AustralianClassifierEngine.ClassifyText("password=Tr0ub4dor3xyz", "a.ini");
        Assert.Equal("[REDACTED PASSWORD]", Assert.Single(plain.Hits).MaskedValue);
        var inAddress = AustralianClassifierEngine.ClassifyText("DB_PASSWORD=postgres://svc:Tr0ub4dor3xyz@db.internal:5432/pay", ".env");
        Assert.Equal([ClassifierRuleIds.SecretDbConnectionString], inAddress.UniqueRuleIds);
        Assert.Contains(Abn, AustralianClassifierEngine.ClassifyText("ACME Pty Ltd 51 824 753 556", "invoice.txt").UniqueRuleIds);
    }

    [Fact]
    public void NumbersInATable_AreNotIdentifiersUnlessSomethingSaysSo()
    {
        static ClassificationResult Classify(string text) => AustralianClassifierEngine.ClassifyText(text, "notes.txt");

        // Red, green and blue for each step, and the corners of a drawing. The middle rows pass the checks by chance.
        Assert.Empty(Classify("22: 321 300 277\n23: 123 456 782\n24: 352 330 305\n").Hits);
        Assert.Empty(Classify("8: 88 75 62\n9: 123 456 782\n10: 102 98 75\n").Hits);
        Assert.Empty(Classify("l 18.052734375 27.2428778131 17.244140625 26.432\n").Hits);

        // Parts of a file name, a font and a UUID.
        Assert.Empty(Classify("Files d100000-001 and d00001-001.\n-medium-r-normal-*-18-120-100-100-c-90\n11111111-2222-3333-4444-555555555555\n").Hits);
        Assert.Empty(Classify("In /etc/passwd:\n    postfix:*:12345:12345:postfix:/no/where:/no/shell\n").Hits);

        Assert.Equal([ClassifierRuleIds.SecretPassword], Classify("prod/db/password: Tr0ub4dor3xyz\n").UniqueRuleIds);

        // The same numbers where a person wrote them down.
        Assert.Equal([ClassifierRuleIds.AuTfn], Classify("123 456 782\n865 414 088\n459 599 230\n").UniqueRuleIds);
        Assert.Equal([ClassifierRuleIds.AuTfn], Classify("Rang Casey about the form.\n123 456 782\nWill call back.").UniqueRuleIds);
        Assert.Equal([ClassifierRuleIds.AuTfn], Classify("Line 1 of 3: 14 22 9\nTFN 123 456 782\n12 10 1\n").UniqueRuleIds);
    }
}
