using System.Text;

namespace Riffle.Connectors;

/// <summary>
/// Deterministic, 100% synthetic Australian tenancy fixture payloads shared across
/// fixture-mode connectors so shadow-data duplicate detection and blast-radius
/// graphs work consistently out of the box without any real customer data.
/// </summary>
public static class FixturePayloads
{
    // Matches fixtures/demo-tenancy/exports/FY26-Payroll-TFN-Export.csv so duplicate
    // shadow copies across SharePoint, AWS S3, Azure Blob, and Local FS cluster cleanly.
    public const string PayrollTfnExportCsv =
        "employee_id,full_name,state,tfn,bsb,account_number,supplier_abn\n" +
        "EMP-1001,Alex Mercer,ACT,865 414 088,062-000,10482931,51 824 753 556\n" +
        "EMP-1002,Priya Nair,NSW,123 456 782,032-000,20938471,53 004 085 616\n" +
        "EMP-1003,Lachlan Reid,VIC,865 414 088,083-004,33491820,51 824 753 556\n";

    public const string CabinetBriefingProtected =
        "PROTECTED // CABINET // AUSTEO\n" +
        "X-Protective-Marking: VER=2018.4, NS=gov.au, SEC=PROTECTED, CAVEAT=SH:CABINET, ACCESS=LEGAL-PRIVILEGE\n\n" +
        "Australian Sovereign Hosting Transition Brief\n" +
        "Lead Assessor Medicare Ref: 2428 77910 1/2\n" +
        "NSW Driver Licence: 12345678\n" +
        "Contracting Entity ABN: 51 824 753 556\n";

    public const string CitizenIntakeHealthCsv =
        "OFFICIAL: Sensitive // PERSONAL PRIVACY\n" +
        "intake_id,full_name,medicare_number,state,driver_licence,passport_number\n" +
        "CIT-9001,Hannah O'Brien,2428 77910 1,VIC,987654321,PA1234567\n" +
        "CIT-9002,Marcus Chen,6000 00006 1,QLD,012345678,N7654321\n";

    public static string DevOpsStagingSecrets =>
        "# Legacy staging deployment credentials (synthetic fixture)\n" +
        "AWS_REGION=ap-southeast-2\n" +
        "AWS_ACCESS_KEY_ID=AKIA" + "9X8Y7Z6W5V4U3T2S\n" +
        "AWS_SECRET_ACCESS_KEY=" + "mN7pQ2rS9tU4vW1xY6zA3bC8dE5fG0hJ2kL4mP9q\n" +
        "GITHUB_TOKEN=ghp_" + "4kL9mN2pQ7rS5tU1vW8xY3zA6bC0dE2fG5hJ\n" +
        "AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=agencystagingau;Acco" + "untKey=U29tZVN5bnRoZXRpY0F6dXJlS2V5Rm9yUmlmZmxlRGVtb09ubHlOb3RSZWFsPT0=;EndpointSuffix=core.windows.net\n";

    public const string PublicAgencyFaq =
        "Australian Agency Public Services FAQ\n\n" +
        "Welcome to our official website. All public forms are protected by TLS 1.3.\n" +
        "For general enquiries, call our Canberra reception desk during business hours.\n" +
        "Document Reference: 904218332.\n";

    public static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);
}
