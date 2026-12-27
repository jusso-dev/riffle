using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Lists of people, which have no check digit to go by. Everyone here is made up.</summary>
public sealed class ClassifierPeopleTests
{
    private static ClassificationResult Classify(string content, string name) => AustralianClassifierEngine.ClassifyBuffer(Encoding.UTF8.GetBytes(content), name);

    private static string Lines(int count, Func<int, string> line) => string.Join('\n', Enumerable.Range(1, count).Select(line));

    private static string Name(int i) => $"{(char)('A' + (i % 26))}bbey {(char)('A' + (i / 26 % 26))}lder";

    [Fact]
    public void CustomerList_IsFoundInWhateverFormItIsKept()
    {
        var csv = "customer_id,firstName,lastName,emailAddress,mobile\n" + Lines(40, static i => $"{i},Abbey,Alder,person{i}@mail.net.au,0412 345 {i:D3}");
        var json = $"[{string.Join(',', Enumerable.Range(1, 40).Select(static i => $$$"""{"fullName":"{{{Name(i)}}}","contact":{"email":"person{{{i}}}@mail.net.au","phone":"+61 412 345 {{{i:D3}}}"}}"""))}]";
        var jsonLines = Lines(40, static i => $$"""{"name":"{{Name(i)}}","dob":"1980-02-{{(i % 28) + 1:D2}}","address":"{{i}} Example Street, Dubbo NSW"}""");
        var sql = "CREATE TABLE `members` (`id` int, `surname` text, `date_of_birth` date, `home_phone` text);\nINSERT INTO `members` VALUES " + string.Join(',', Enumerable.Range(1, 40).Select(static i => $"({i},'{Name(i)}','1971-05-04','02 6000 0{i:D3}')")) + ";";
        var cards = Lines(40, static i => $"BEGIN:VCARD\nFN:{Name(i)}\nTEL:0412 345 {i:D3}\nEMAIL:person{i}@mail.net.au\nEND:VCARD");
        var page = "<table><tr><th>Name</th><th>E-mail</th></tr>" + Lines(40, static i => $"<tr><td>{Name(i)}</td><td>person{i}@mail.net.au</td></tr>") + "</table>";
        var xml = $"<people>{Lines(40, static i => $"<person><Name>{Name(i)}</Name><Email>person{i}@mail.net.au</Email><Phone>0412345{i:D3}</Phone></person>")}</people>";

        foreach (var (content, name) in new[] { (csv, "customers.csv"), (json, "customers.json"), (jsonLines, "people.jsonl"), (sql, "members.sql"), (cards, "contacts.vcf"), (page, "directory.html"), (xml, "people.xml") })
        {
            var result = Classify(content, name);
            Assert.True(result.CountsByRule.GetValueOrDefault(ClassifierRuleIds.ContactDetails) == 40, $"{name}: {result.CountsByRule.GetValueOrDefault(ClassifierRuleIds.ContactDetails)} people");
        }
    }

    [Fact]
    public void SamePersonOnManyRows_CountsOnce()
    {
        var orders = "order,customer name,email\n" + Lines(300, static i => $"{i},Abbey Alder,person{i % 12}@mail.net.au");
        Assert.Equal(12, Classify(orders, "orders.csv").CountsByRule[ClassifierRuleIds.ContactDetails]);

        // One name and 20 dates of birth are 20 people.
        var namesakes = "Patient Name,DOB\n" + Lines(60, static i => $"Abbey Alder,{(i % 20) + 1}/02/1980");
        Assert.Equal(20, Classify(namesakes, "patients.csv").CountsByRule[ClassifierRuleIds.ContactDetails]);
    }

    [Fact]
    public void HealthRecords_AreFoundAndTheirDetailsAreHidden()
    {
        var csv = "Patient Name,DOB,Diagnosis,Medication\n" + Lines(5, static i => $"{Name(i)},0{i}/02/1980,Type 2 diabetes,Metformin");

        var result = Classify(csv, "clinic.csv");

        Assert.Equal(5, result.CountsByRule[ClassifierRuleIds.HealthInformation]);
        Assert.All(result.Hits.Where(static h => h.RuleId == ClassifierRuleIds.HealthInformation), static h => Assert.Equal(("[REDACTED]", Severities.High), (h.MaskedValue, h.Severity)));
        Assert.False(result.CountsByRule.ContainsKey(ClassifierRuleIds.ContactDetails)); // Five people is not a customer list.
    }

    [Theory]
    [InlineData("name,email\nAbbey Alder,abbey@mail.net.au\nBrook Birch,brook@mail.net.au\n")] // A few people, such as the authors of something.
    [InlineData("ROWS:name,email:Abbey Alder,person{0}@example.com")] // Made up, on a domain kept for examples.
    [InlineData("ROWS:product name,description,address:Kettle {0},Boils water,Aisle {0} Shelf B")]
    [InlineData("ROWS:hostname,ip address,contact:web{0},10.0.0.{0},platform")]
    [InlineData("ROWS:service name,health status,owner email:billing{0},healthy,person{0}@mail.net.au")]
    [InlineData("ROWS:test name,test result,tester email:Sign in {0},passed,person{0}@mail.net.au")]
    [InlineData("ROWS:company name,phone:Widgets {0} Pty Ltd,02 6000 1{0:D3}")]
    [InlineData("ROWS:name,email,phone:Abbey {0},not given,n/a")]
    [InlineData("ROWS:Patient Name,DOB,Diagnosis:A{0},01/02/1980,none")]
    [InlineData("ROWS:user name,login:abbey{0},person{0}@mail.net.au")]
    [InlineData("ROWS:contributors name,contributors email:Abbey Alder,person{0}@mail.net.au")]
    [InlineData("ROWS:suburb,postcode,population:Dubbo {0},2830,38000")]
    public void ListOfOtherThings_IsNotAListOfPeople(string sample)
    {
        var parts = sample.Split(':', 3);
        var csv = parts[0] == "ROWS" ? $"{parts[1]}\n" + Lines(50, i => string.Format(null, parts[2], i)) : sample;

        var result = Classify(csv, "list.csv");

        Assert.DoesNotContain(ClassifierRuleIds.ContactDetails, result.UniqueRuleIds);
        Assert.DoesNotContain(ClassifierRuleIds.HealthInformation, result.UniqueRuleIds);
    }

    [Theory]
    [InlineData("Indigenous status", "Aboriginal")]
    [InlineData("aboriginal_or_torres_strait_islander", "Y")]
    [InlineData("Ethnicity", "Vietnamese")]
    [InlineData("Religion", "Buddhist")]
    [InlineData("PoliticalParty", "Example Party")]
    [InlineData("Union member", "yes")]
    [InlineData("Sexual orientation", "Gay")]
    [InlineData("Criminal record", "Assault, 2014")]
    public void WhatThePrivacyActCallsSensitive_IsFoundAndHidden(string heading, string value)
    {
        var csv = $"Client Name,DOB,{heading}\n" + Lines(5, i => $"{Name(i)},0{i + 1}/02/1980,\"{value}\"");

        var result = Classify(csv, "clients.csv");

        Assert.Equal(5, result.CountsByRule[ClassifierRuleIds.SensitiveInformation]);
        Assert.All(result.Hits.Where(static h => h.RuleId == ClassifierRuleIds.SensitiveInformation), static h => Assert.Equal(("[REDACTED]", Severities.High), (h.MaskedValue, h.Severity)));
    }

    [Theory]
    [InlineData("ROWS:Client Name,DOB,Indigenous status:A{0},01/02/1980,Prefer not to say")]
    [InlineData("ROWS:Client Name,DOB,Indigenous status:A{0},01/02/1980,Neither Aboriginal nor Torres Strait Islander")]
    [InlineData("ROWS:Client Name,DOB,Criminal record:A{0},01/02/1980,No")]
    [InlineData("ROWS:Horse,Race,Odds:Runner {0},Race {0},7")]
    [InlineData("ROWS:Region,Religion,Population:Region {0},Anglican,3800")] // Numbers of people, and nobody in particular.
    [InlineData("ROWS:Table name,Union members:t{0},yes")]
    public void NothingSaidAboutAnyone_IsNotSensitive(string sample)
    {
        var parts = sample.Split(':', 3);
        var csv = $"{parts[1]}\n" + Lines(50, i => string.Format(null, parts[2], i));
        Assert.DoesNotContain(ClassifierRuleIds.SensitiveInformation, Classify(csv, "list.csv").UniqueRuleIds);
    }

    [Fact]
    public void IdentifiersBesideThem_AreStillFound()
    {
        var csv = "name,email,tfn\n" + Lines(12, static i => $"{Name(i)},person{i}@mail.net.au,123 456 782");
        Assert.Equal([ClassifierRuleIds.AuTfn, ClassifierRuleIds.ContactDetails], Classify(csv, "staff.csv").UniqueRuleIds);
    }
}
