using System.Formats.Asn1;

namespace Riffle.Classifiers;

/// <summary>Opens a file or message that was signed or encrypted with a certificate (S/MIME, .p7m and .p7s).</summary>
internal static class SignedFile
{
    private const string Data = "1.2.840.113549.1.7.1";
    private const string Signed = "1.2.840.113549.1.7.2";
    private const string Encrypted = "1.2.840.113549.1.7.3";

    /// <summary>How each of these starts: a list whose first item is one of the numbers above.</summary>
    public static bool IsMatch(ReadOnlySpan<byte> data) =>
        data.Length > 20 && data[0] == 0x30 && data[..20].IndexOf((ReadOnlySpan<byte>)[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07]) is > 0 and <= 6;

    /// <summary>What was signed, or null when the signature is kept apart from it.</summary>
    /// <param name="isEncrypted">True when it takes the key of the person it was sent to.</param>
    public static byte[]? Open(ReadOnlyMemory<byte> file, out bool isEncrypted)
    {
        isEncrypted = false;
        try
        {
            var outer = new AsnReader(file, AsnEncodingRules.BER).ReadSequence();
            var kind = outer.ReadObjectIdentifier();
            isEncrypted = kind == Encrypted;
            if (kind != Signed) return null;
            var signed = outer.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadSequence();
            signed.ReadInteger();
            signed.ReadSetOf();
            var content = signed.ReadSequence();
            if (content.ReadObjectIdentifier() != Data || !content.HasData) return null;
            return content.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadOctetString();
        }
        catch (AsnContentException)
        {
            throw new InvalidDataException("The signed file is damaged.");
        }
    }
}
