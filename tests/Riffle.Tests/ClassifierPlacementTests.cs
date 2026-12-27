using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// A format reader that keeps only the parts it knows about can lose the rest without a word. Each case puts
/// a credential somewhere easy to overlook, in every format that Riffle says it can open.
/// </summary>
public sealed class ClassifierPlacementTests
{
    private const string Key = "AKIAQ7RXM4TZKP2WNV5D";

    private static ClassificationResult Classify(string content, string name) => AustralianClassifierEngine.ClassifyBuffer(Encoding.UTF8.GetBytes(content), name);

    public static TheoryData<string, string, string> Places => new()
    {
        { "comment", "app.xml", "<app><!-- KEY --><name>x</name></app>" },
        { "text beside other elements", "app.xml", "<app><p>Use KEY for <b>now</b></p></app>" },
        { "attribute of the root", "app.xml", "<app key=\"KEY\"><name>x</name></app>" },
        { "cdata", "app.xml", "<app><script><![CDATA[var k = 'KEY';]]></script></app>" },
        { "processing instruction", "app.xml", "<?deploy key=\"KEY\"?><app><name>x</name></app>" },
        { "comment", "web.config", "<configuration><appSettings><!-- <add key=\"AwsKey\" value=\"KEY\" /> --><add key=\"a\" value=\"b\" /></appSettings></configuration>" },
        { "property name", "keys.json", "{\"accounts\":{\"KEY\":true}}" },
        { "property name with no value", "keys.json", "{\"accounts\":{\"KEY\":null,\"x\":{}}}" },
        { "name of an empty object", "keys.json", "{\"accounts\":{\"KEY\":{}}}" },
        { "value in a list", "keys.json", "{\"accounts\":[[\"a\",\"KEY\"]]}" },
        { "comment", "settings.jsonc", "{\n // KEY\n \"a\": 1 }" },
        { "line that is not JSON", "app.jsonl", "{\"a\":\"b\"}\nretrying with KEY\n{\"a\":\"c\"}" },
        { "comment", "app.yaml", "# old: KEY\nname: x\n" },
        { "comment after a value", "app.yaml", "name: x # KEY\n" },
        { "block of text", "app.yaml", "script: |\n  export K=KEY\n  run\nname: x\n" },
        { "list item", "app.yaml", "keys:\n  - KEY\n  - other\n" },
        { "comment", ".env", "NAME=x\n# AWS_ACCESS_KEY_ID=KEY\n" },
        { "comment", "app.ini", "[main]\n; key=KEY\nname=x\n" },
        { "comment", "app.properties", "# key=KEY\nname=x\n" },
        { "comment", "app.toml", "# key = \"KEY\"\nname = \"x\"\n" },
        { "list", "app.toml", "keys = [\n  \"KEY\",\n]\n" },
        { "comment", "main.tf", "# KEY\nresource \"a\" \"b\" {\n  name = \"x\"\n}\n" },
        { "heredoc", "main.tf", "resource \"a\" \"b\" {\n  user_data = <<EOT\nexport K=KEY\nEOT\n}\n" },
        { "line before the headings", "a.csv", "Exported with KEY\nname,age\nx,1\n" },
        { "column with no heading", "a.csv", "name,age\nx,1,KEY\n" },
        { "heading", "a.csv", "name,KEY\nx,1\n" },
        { "heading of an empty table", "a.csv", "name,KEY\n" },
        { "single column at the end", "a.csv", "name,age\nx,1\n\nKEY\n" },
        { "comment", "page.html", "<html><!-- KEY --><p>x</p></html>" },
        { "script", "page.html", "<html><script>const k = 'KEY';</script><p>x</p></html>" },
        { "attribute", "page.html", "<html><body data-key=\"KEY\"><p>x</p></body></html>" },
        { "form field", "page.html", "<form><input name=\"k\" value=\"KEY\"></form>" },
        { "table caption", "page.html", "<table><caption>KEY</caption><tr><th>a</th><th>b</th></tr><tr><td>1</td><td>2</td></tr></table>" },
        { "table heading", "page.html", "<table><tr><th>KEY</th><th>b</th></tr><tr><td></td><td>2</td></tr></table>" },
        { "row above the headings", "page.html", "<table><tr><td>KEY</td><td>z</td></tr><tr><th>a</th><th>b</th></tr><tr><td>1</td><td>2</td></tr></table>" },
        { "table heading", "notes.md", "| KEY | b |\n|---|---|\n| | 2 |\n" },
        { "comment", "notes.md", "<!-- KEY -->\n| a | b |\n|---|---|\n| 1 | 2 |\n" },
        { "comment", "dump.sql", "-- KEY\nSELECT 1;\n" },
        { "statement beside an insert", "dump.sql", "INSERT INTO t (a) VALUES ('x');\nUPDATE t SET a = 'KEY';\n" },
        { "insert with no column names", "dump.sql", "INSERT INTO t (a) VALUES ('x');\nINSERT INTO `u` VALUES (1,'KEY');\n" },
        { "block comment", "dump.sql", "/* KEY */\nINSERT INTO t (a) VALUES ('x');\n" },
        { "national text", "dump.sql", "INSERT [dbo].[T] ([Id], [K]) VALUES (1, N'KEY')\nGO\n" },
        { "copied rows with no column names", "dump.sql", "COPY t (a) FROM stdin;\nx\n\\.\nCOPY u FROM stdin;\n1\tKEY\n\\.\n" },
        { "row that is not a pair", "server.log", "level=info msg=\"ok\" id=1\nfailed for KEY\n" },
        { "text beside pairs", "server.log", "2026-01-01 KEY level=info msg=\"ok\" id=1\n" },
        { "note", "cal.ics", "BEGIN:VCALENDAR\nBEGIN:VEVENT\nDESCRIPTION:Use KEY\nEND:VEVENT\nEND:VCALENDAR\n" },
        { "identifier", "cal.ics", "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:KEY\nSUMMARY:x\nEND:VEVENT\nEND:VCALENDAR\n" },
        { "property with settings", "card.vcf", "BEGIN:VCARD\nFN:X\nX-KEY;TYPE=KEY:1\nNOTE:x\nEND:VCARD\n" },
        { "comment", "app.plist", "<plist><!-- KEY --><dict><key>a</key><string>b</string></dict></plist>" },
        { "list", "app.plist", "<plist><dict><key>a</key><array><string>KEY</string></array></dict></plist>" },
        { "comment", "app.reg", "Windows Registry Editor Version 5.00\n; KEY\n[HKEY_CURRENT_USER\\X]\n\"a\"=\"b\"\n" },
        { "key path", "app.reg", "Windows Registry Editor Version 5.00\n[HKEY_CURRENT_USER\\KEY]\n\"a\"=\"b\"\n" },
        { "comment", "people.ldif", "# KEY\ndn: cn=x\ncn: x\n" },
        { "comment", "calls.http", "# KEY\nGET https://example.net/\n" },
        { "address", "calls.http", "GET https://example.net/?k=KEY\nAccept: */*\n" },
        { "comment", "app.service", "# KEY\n[Service]\nExecStart=/bin/x\n" },
        { "comment", "Dockerfile", "# KEY\nFROM x\nRUN y\n" },
        { "command", "Dockerfile", "FROM x\nRUN curl -u KEY https://example.net\n" },
        { "comment", ".gitconfig", "# KEY\n[user]\nname = x\n" },
        { "comment", "crontab", "# KEY\n* * * * * run\n" },
        { "command", "crontab", "* * * * * run --key KEY\n" },
        { "comment", "nginx.conf", "# KEY\nserver { listen 80; }\n" },
        { "setting", "nginx.conf", "server { listen 80; proxy_set_header X-Key KEY; }\n" },
        { "error in a notebook", "a.ipynb", "{\"cells\":[{\"cell_type\":\"code\",\"source\":[\"x\"],\"outputs\":[{\"output_type\":\"error\",\"ename\":\"E\",\"evalue\":\"bad KEY\",\"traceback\":[\"t\"]}]}]}" },
        { "details of a notebook", "a.ipynb", "{\"metadata\":{\"k\":\"KEY\"},\"cells\":[{\"cell_type\":\"code\",\"metadata\":{},\"source\":[\"x\"],\"outputs\":[]}]}" },
        { "web page in a notebook", "a.ipynb", "{\"cells\":[{\"cell_type\":\"code\",\"source\":[\"x\"],\"outputs\":[{\"output_type\":\"display_data\",\"data\":{\"text/html\":[\"<b>KEY</b>\"]}}]}]}" },
        { "comment", "main.py", "# KEY\nprint(1)\n" },
        { "comment", "main.bicep", "// KEY\nparam x string = 'y'\n" },
        { "heading of an email", "mail.eml", "Subject: x\nX-Key: KEY\n\nHello\n" },
        { "text before the parts of an email", "mail.eml", "Subject: x\nContent-Type: multipart/mixed; boundary=b\n\nKEY\n--b\n\nHello\n--b--\n" },
    };

    [Theory]
    [MemberData(nameof(Places))]
    public void CredentialAnywhereInAFile_IsFound(string place, string name, string content)
    {
        var result = Classify(content.Replace("KEY", Key, StringComparison.Ordinal).Replace($"H{Key}_", "HKEY_", StringComparison.Ordinal), name);

        Assert.True(result.UniqueRuleIds.Contains(ClassifierRuleIds.SecretAwsAccessKey), $"The {place} in {name} was not read.");
    }

    [Fact]
    public void DatabaseSavedAsSql_KeepsTheColumnBesideEachValue()
    {
        // As mysqldump writes it: the columns are only in CREATE TABLE. The order number passes the same check as a tax file number.
        const string MySql = """
            -- MySQL dump 10.13
            DROP TABLE IF EXISTS `staff`;
            CREATE TABLE `staff` (
              `id` int(11) NOT NULL AUTO_INCREMENT,
              `order_no` varchar(9) DEFAULT 'n/a, none',
              `tax_file_number` char(9) DEFAULT NULL COMMENT 'given on form (1)',
              PRIMARY KEY (`id`),
              KEY `by_order` (`order_no`)
            ) ENGINE=InnoDB;
            INSERT INTO `staff` VALUES (1,'865414088','123456782'),(2,'it\'s; (odd)','459599230');
            """;
        // As SQL Server writes it: no semicolons, and the text marked with an N.
        const string SqlServer = """
            INSERT [dbo].[Staff] ([Order No], [TFN], [Added]) VALUES (N'865414088', N'123456782', CAST(N'2026-01-05' AS Date))
            GO
            INSERT [dbo].[Staff] ([Order No], [TFN], [Added]) VALUES (N'C:\temp\', N'459599230', NULL)
            GO
            """;
        const string Postgres = "CREATE TABLE public.staff (\n    order_no text,\n    tfn character(9)\n);\nCOPY public.staff FROM stdin;\n865414088\t123456782\n\\N\t459599230\n\\.\n";

        foreach (var export in new[] { MySql, SqlServer, Postgres })
        {
            var result = Classify(export, "export.sql");
            Assert.Equal(2, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        }
    }

    [Fact]
    public void LargeTableInASqlExport_IsReadToItsEnd()
    {
        var rows = string.Join(',', Enumerable.Range(0, 8_000).Select(static i => $"({i},'Person number {i}',NULL)"));
        var result = Classify($"INSERT INTO a (id) VALUES (1);\nCREATE TABLE staff (id int, name text, tfn text);\nINSERT INTO staff VALUES {rows},(9000,'Last','123456782');\n", "export.sql");

        Assert.Equal(1, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.False(result.Truncated);
    }

    [Fact]
    public void WhatAReaderPassedOn_IsNotReadASecondTime()
    {
        const string Page = "<html><body class=\"wide\"><table><tr><th>TFN</th><th>Order</th></tr><tr><td>none</td><td>865 414 088</td></tr></table></body></html>";

        var other = Assert.Single(DocumentExtractor.Extract(Encoding.UTF8.GetBytes(Page), "page.html").Segments, static s => s.Source == "html:other");

        Assert.DoesNotContain("865", other.Text, StringComparison.Ordinal);
        Assert.Empty(Classify(Page, "page.html").Hits);
    }
}
