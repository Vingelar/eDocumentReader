using System.Text;
using eDocumentReader.Core.Documents;
using eDocumentReader.Core.Logging;
using eDocumentReader.Core.Tlv;
using eDocumentReader.Core.Transport;
using eDocumentReader.Core.Util;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace eDocumentReader.Tests;

/// <summary>
/// Austrian e-card. Structure files (EF.DIR records, EF.VERSION, TokenInfo, AODF, DODF, ODF, CDF) are byte-exact from a
/// real card and contain no personal data; the personal data (EF.Grunddaten, EF.EHIC) are invented ("Max Muster").
/// </summary>
public class ECardTests
{
    private static readonly byte[] DirPersonendaten = Hex.Parse("61 20 4F 08 D0 40 00 00 17 01 01 01 50 10 53 56 2D 50 65 72 73 6F 6E 65 6E 64 61 74 65 6E 51 02 3F 01");
    private static readonly byte[] DirSvSignatur = Hex.Parse("61 31 4F 08 D0 40 00 00 17 00 10 01 50 0B 53 56 2D 53 69 67 6E 61 74 75 72 51 02 3F 02 73 14 30 08 04 06 3F 00 3F 02 50 31 A0 08 04 06 3F 00 3F 02 50 32");
    private static readonly byte[] Version = Hex.Parse("A5 0E 53 02 01 20 54 08 01 01 03 01 04 01 70 01");
    private static readonly byte[] TokenInfo = Hex.Parse("30 44 02 01 01 80 06 65 2D 63 61 72 64 03 02 06 40 A2 33 30 17 02 01 01 02 02 10 41 05 00 03 02 06 40 06 08 2A 86 48 CE 3D 04 03 02 30 18 02 01 02 02 02 10 50 05 00 03 02 00 01 06 09 2B 81 05 10 86 48 3F 00 02");
    private static readonly byte[] Aodf = Hex.Parse("30 38 30 13 0C 0A 4B 61 72 74 65 6E 2D 50 49 4E 03 02 06 C0 04 01 70 30 03 04 01 01 A1 1C 30 1A 03 03 04 08 10 0A 01 04 02 01 04 02 01 00 02 01 0C 80 01 01 30 04 04 02 3F 00 30 34 30 10 0C 0A 4B 61 72 74 65 6E 2D 50 55 4B 03 02 07 80 30 03 04 01 70 A1 1B 30 19 03 02 01 3A 0A 01 04 02 01 08 02 01 00 02 01 0C 80 01 02 30 04 04 02 3F 00");
    private static readonly byte[] Dodf = Hex.Parse("30 26 30 0C 0C 0A 47 72 75 6E 64 64 61 74 65 6E 30 0A 06 08 2A 28 00 0A 01 04 01 3C A1 0A 30 08 04 06 3F 00 3F 01 EF 01 30 20 30 06 0C 04 45 48 49 43 30 0A 06 08 2A 28 00 0A 01 04 01 3E A1 0A 30 08 04 06 3F 00 3F 01 EF 02 30 22 30 08 0C 06 53 74 61 74 75 73 30 0A 06 08 2A 28 00 0A 01 04 01 40 A1 0A 30 08 04 06 3F 00 3F 01 EF 04");
    private static readonly byte[] SvSigOdf = Hex.Parse("A0 06 30 04 04 02 50 35 A4 06 30 04 04 02 50 38 A7 0A 30 08 04 06 3F 00 3F 01 EF 00");
    private static readonly byte[] SvSigCdf = Hex.Parse("30 28 30 17 0C 15 53 56 2D 53 69 67 6E 61 74 75 72 7A 65 72 74 69 66 69 6B 61 74 30 03 04 01 07 A1 08 30 06 30 04 04 02 2F 01 30 29 30 15 0C 13 43 41 2D 53 56 53 69 67 2D 5A 65 72 74 69 66 69 6B 61 74 30 06 04 01 08 01 01 FF A1 08 30 06 30 04 04 02 2F 02");

    private static byte[] Attribute(string oid, params byte[][] values) =>
        BerTlv.EncodeConstructed(0x30, new Org.BouncyCastle.Asn1.DerObjectIdentifier(oid).GetEncoded(), BerTlv.EncodeConstructed(0x31, values));

    private static byte[] Utf8(string s) => BerTlv.Encode(0x0C, Encoding.UTF8.GetBytes(s));
    private static byte[] Str(byte tag, string s) => BerTlv.Encode(tag, Encoding.ASCII.GetBytes(s));

    private static readonly byte[] Grunddaten = BerTlv.EncodeConstructed(0x30,
        Attribute("1.2.40.0.10.1.4.1.1", Str(0x12, "2345010180")),
        Attribute("1.2.40.0.10.1.4.1.3", BerTlv.Encode(0x02, [1])),
        Attribute("2.5.4.42", Utf8("Max")),
        Attribute("2.5.4.4", Utf8("Muster")),
        Attribute("1.3.6.1.5.5.7.9.1", Str(0x18, "19800101120000Z")),
        Attribute("1.3.6.1.5.5.7.9.3", Str(0x13, "M")));

    private static readonly byte[] Ehic = BerTlv.EncodeConstructed(0x30,
        Attribute("2.5.4.6", Str(0x13, "AT")),
        Attribute("1.2.40.0.10.1.4.1.25", Utf8("Muster")),
        Attribute("1.2.40.0.10.1.4.1.20", BerTlv.Encode(0x04, Encoding.ASCII.GetBytes("1X"))),
        Attribute("1.2.40.0.10.1.4.1.23", Str(0x18, "20300101000000Z")));

    [Fact]
    public void Attributes_AreDecodedWithNamesAndFormattedValues()
    {
        var fields = ECard.DecodeAttributes(Grunddaten, "EF.Grunddaten");
        Assert.Equal(6, fields.Count);
        Assert.Contains(fields, f => f.Oid == "1.2.40.0.10.1.4.1.1" && f.Value == "2345010180" && f.Name.Contains("Sozialversicherungsnummer"));
        Assert.Contains(fields, f => f.Oid == "1.3.6.1.5.5.7.9.1" && f.Value == "01.01.1980");
        Assert.Contains(fields, f => f.Oid == "1.3.6.1.5.5.7.9.3" && f.Value == "M (männlich)");
        Assert.Contains(fields, f => f.Oid == "1.2.40.0.10.1.4.1.3" && f.Value == "1");
        Assert.All(fields, f => Assert.Empty(f.Findings));

        var ehic = ECard.DecodeAttributes(Ehic, "EF.EHIC");
        Assert.Contains(ehic, f => f.Oid == "1.2.40.0.10.1.4.1.20" && f.Value.StartsWith("1X – ÖGK", StringComparison.Ordinal));
        Assert.Contains(ehic, f => f.Oid == "1.2.40.0.10.1.4.1.23" && f.Value == "01.01.2030");
    }

    [Fact]
    public void Attributes_UnexpectedStructure_IsReportedNotGuessed()
    {
        var fields = ECard.DecodeAttributes(BerTlv.EncodeConstructed(0x30, BerTlv.Encode(0x04, [1, 2])), "EF.X");
        Assert.Single(fields);
        Assert.NotEmpty(fields[0].Findings);
    }

    [Fact]
    public void Pkcs15_DodfCdfAodf_FromRealCard()
    {
        var dodf = ECard.DecodePkcs15Directory(Dodf);
        Assert.Equal(["Grunddaten", "EHIC", "Status"], dodf.Select(e => e.Label));
        Assert.Equal("3F003F01EF01", Hex.Compact(dodf[0].Path!));
        Assert.Equal("1.2.40.0.10.1.4.1.60", dodf[0].Oid);

        var cdf = ECard.DecodePkcs15Directory(SvSigCdf);
        Assert.Equal(["SV-Signaturzertifikat", "CA-SVSig-Zertifikat"], cdf.Select(e => e.Label));
        Assert.Equal("2F02", Hex.Compact(cdf[1].Path!));

        var aodf = ECard.DecodePkcs15Directory(Aodf);
        Assert.Equal([("Karten-PIN", 1), ("Karten-PUK", 2)], aodf.Select(e => (e.Label, e.Reference ?? -1)));

        var odf = ECard.DecodeOdf(SvSigOdf);
        Assert.Equal(["PrKDF", "CDF", "DODF"], odf.Select(o => ECard.OdfName(o.Tag)));
        Assert.Equal("3F003F01EF00", Hex.Compact(odf[2].Path));
    }

    [Fact]
    public void VersionTokenInfoAndDir_FromRealCard()
    {
        Assert.Equal("1.20", ECard.DecodeVersion(Version));
        Assert.Contains(ECard.DecodeTokenInfo(TokenInfo, "EF.TokenInfo"), f => f.Name == "TokenInfo.label" && f.Value == "e-card");
        var dir = ECard.DecodeDirRecord(DirSvSignatur)!.Value;
        Assert.Equal("D040000017001001", Hex.Compact(dir.Aid));
        Assert.Equal("SV-Signatur", dir.Label);
        Assert.Equal("3F02", dir.Path);
    }

    [Fact]
    public void FindImage_DetectsJpegAndJpeg2000()
    {
        Assert.NotNull(ECard.FindImage([0x30, 0x10, 0xFF, 0xD8, 0xFF, 0xE0]));
        Assert.NotNull(ECard.FindImage([0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A]));
        Assert.Null(ECard.FindImage(Grunddaten));
    }

    [Fact]
    public void Read_Contact_ReadsPersonalDataApplicationsAndCertificate()
    {
        var card = SimulatedECard.Create(CardInterface.Contact, Certificate());
        var result = new ECardReader(new CardChannel(card, Logger.Null)).Read();

        Assert.False(result.PersonalDataProtected);
        Assert.Equal("1.20", result.Version);
        Assert.Equal(["SV-Personendaten", "SV-Signatur"], result.Applications.Select(a => a.Name));
        Assert.Contains(result.PersonFields, f => f.File == "SV-Personendaten/EF.Grunddaten" && f.Value == "Muster");
        Assert.Contains(result.PersonFields, f => f.File == "SV-Personendaten/EF.EHIC" && f.Oid == "1.2.40.0.10.1.4.1.23");
        Assert.Contains(result.Fields, f => f.File == "MF/EF.AODF" && f.Name.Contains("Karten-PUK"));
        Assert.Contains(result.Fields, f => f.File == "SV-Personendaten/EF.Status" && f.Value.Contains("keine Einträge"));
        Assert.Single(result.Certificates);
        Assert.Equal("SV-Signatur/EF.C.CA.SV-Sig", result.Certificates[0].File);
        Assert.False(result.ImageFound);
        Assert.Contains(result.Fields, f => f.File == "MF/EF.ICCSN" && f.Value == "80001234");
        Assert.Contains(result.Fields, f => f.File == "MF/EF.CVC.2F04" && f.Name.Contains("CHR") && f.Value == "ATTESTDV00001");
        Assert.Contains(result.Fields, f => f.File == "MF/EF.CVC.2F04" && f.Value == "01.01.2020 – 01.01.2040");
        // The DODF named twice (SV-Personendaten EF00 and the ODF of SV-Signatur) is read once.
        Assert.Single(result.Files, f => f.Name.EndsWith("EF.DODF", StringComparison.Ordinal));
        // Read-only: no VERIFY, UPDATE, WRITE or key use.
        Assert.DoesNotContain(card.Sent, c => c[1] is 0x20 or 0xD6 or 0xD0 or 0xDC or 0x2A or 0x88);
    }

    [Fact]
    public void Read_Contactless_PersonalDataProtected_NoPace()
    {
        var card = SimulatedECard.Create(CardInterface.Contactless, Certificate());
        var result = new ECardReader(new CardChannel(card, Logger.Null)).Read();

        Assert.True(result.PersonalDataProtected);
        Assert.Empty(result.PersonFields);
        Assert.Contains(result.Steps, s => s.Outcome == StepOutcome.NotSupported && s.Detail.Contains("EF.CardAccess"));
        Assert.Contains(result.Steps, s => s.Name.Contains("EF.Grunddaten") && s.Outcome == StepOutcome.Failed && s.Detail.Contains("6982"));
        Assert.Single(result.Certificates);
        Assert.Contains(result.Fields, f => f.File == "MF/EF.CVC.2F04" && f.Name.Contains("CAR") && f.Value == "ATTESTCA00001");
        Assert.Contains(result.Steps, s => s.Name.Contains("EF.ICCSN") && s.Outcome == StepOutcome.Warning);
    }

    /// <summary>Invented CV certificate in the layout of the MF 2F04 file (TR-03110-3 Table 23; dummy key and signature).</summary>
    private static byte[] Cvc()
    {
        static byte[] Tlv(byte[] tag, params byte[][] parts)
        {
            var v = parts.SelectMany(p => p).ToArray();
            return [.. tag, .. (v.Length < 0x80 ? new[] { (byte)v.Length } : [0x81, (byte)v.Length]), .. v];
        }
        var body = Tlv([0x7F, 0x4E],
            Tlv([0x5F, 0x29], [0x00]),
            Tlv([0x42], "ATTESTCA00001"u8.ToArray()),
            Tlv([0x7F, 0x49], Tlv([0x06], [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x02, 0x03]), Tlv([0x86], [0x04, 0x01, 0x02])),
            Tlv([0x5F, 0x20], "ATTESTDV00001"u8.ToArray()),
            Tlv([0x7F, 0x4C], Tlv([0x06], [0x2A, 0x28, 0x00, 0x0A, 0x01, 0x04, 0x01, 0x50]), Tlv([0x53], [0x40, 0x00])),
            Tlv([0x5F, 0x25], [0x02, 0x00, 0x00, 0x01, 0x00, 0x01]),
            Tlv([0x5F, 0x24], [0x04, 0x00, 0x00, 0x01, 0x00, 0x01]));
        return Tlv([0x7F, 0x21], body, Tlv([0x5F, 0x37], new byte[64]));
    }

    private static byte[] Certificate()
    {
        var gen = new ECKeyPairGenerator();
        gen.Init(new ECKeyGenerationParameters(Org.BouncyCastle.Asn1.TeleTrust.TeleTrusTObjectIdentifiers.BrainpoolP256R1, new SecureRandom()));
        var keys = gen.GenerateKeyPair();
        var c = new X509V3CertificateGenerator();
        var name = new X509Name("C=AT,O=Test-SV,OU=Test CA");
        c.SetSerialNumber(BigInteger.One);
        c.SetIssuerDN(name);
        c.SetSubjectDN(name);
        c.SetNotBefore(new DateTime(2020, 1, 1));
        c.SetNotAfter(new DateTime(2040, 1, 1));
        c.SetPublicKey(keys.Public);
        return c.Generate(new Asn1SignatureFactory("SHA256withECDSA", keys.Private)).GetEncoded();
    }

    /// <summary>Minimal e-card file system: SELECT (MF, AID, DF, EF with FCP), READ BINARY, READ RECORD, MSE → 6982.</summary>
    private sealed class SimulatedECard(CardInterface iface) : ICardTransport
    {
        private sealed record Ef(byte[]? Data, List<byte[]>? Records, bool ContactOnly);

        private readonly Dictionary<string, Dictionary<ushort, Ef>> dfs = [];
        private readonly Dictionary<string, string> aids = [];
        private string df = "3F00";
        private Ef? ef;
        public List<byte[]> Sent { get; } = [];

        public static SimulatedECard Create(CardInterface iface, byte[] caCertificate)
        {
            var c = new SimulatedECard(iface);
            c.dfs["3F00"] = new()
            {
                [0x2F00] = new(null, [DirPersonendaten, DirSvSignatur], false),
                [0x0032] = new(null, [Version], false),
                [0x5032] = new(TokenInfo, null, false),
                [0x5037] = new(Aodf, null, false),
                [0x2F02] = new([0x5A, 0x04, 0x80, 0x00, 0x12, 0x34], null, true),
                [0x2F04] = new(Cvc(), null, false),
            };
            c.dfs["3F01"] = new()
            {
                [0xEF00] = new(Dodf, null, false),
                [0xEF01] = new(Grunddaten, null, true),
                [0xEF02] = new(Ehic, null, true),
                [0xEF04] = new(null, [], true),
            };
            c.dfs["3F02"] = new()
            {
                [0x5031] = new(SvSigOdf, null, false),
                [0x5038] = new(SvSigCdf, null, false),
                [0x2F02] = new(caCertificate, null, false),
            };
            c.aids["D040000017010101"] = "3F01";
            c.aids["D040000017001001"] = "3F02";
            return c;
        }

        public string Name => "Simulated e-card";
        public byte[] Atr => Hex.Parse("3B DB 96 00 80 B1 FE 45 1F 83 00 31 C0 64 C7 FC 10 00 01 90 00 74");
        public string Protocol => "T=1";
        public CardInterface Interface => iface;

        public byte[] Transmit(byte[] apdu)
        {
            Sent.Add(apdu);
            var (ins, p1, p2) = (apdu[1], apdu[2], apdu[3]);
            var data = apdu.Length > 5 && apdu[4] > 0 && apdu.Length >= 5 + apdu[4] ? apdu[5..(5 + apdu[4])] : [];
            var le = apdu.Length == 5 ? (apdu[4] == 0 ? 256 : apdu[4]) : apdu.Length == 6 + data.Length ? (apdu[^1] == 0 ? 256 : apdu[^1]) : 0;
            switch (ins)
            {
                case 0xA4 when p1 == 0x00 && Hex.Compact(data) == "3F00":
                    df = "3F00"; ef = null; return [0x90, 0x00];
                case 0xA4 when p1 == 0x04:
                    if (!aids.TryGetValue(Hex.Compact(data), out var d)) return [0x6A, 0x82];
                    df = d; ef = null;
                    return p2 == 0x0C ? [0x90, 0x00] : [.. BerTlv.EncodeConstructed(0x6F, BerTlv.Encode(0x83, Hex.Parse(d)), BerTlv.Encode(0x84, data)), 0x90, 0x00];
                case 0xA4 when p1 == 0x01:
                    if (!dfs.ContainsKey(Hex.Compact(data))) return [0x6A, 0x82];
                    df = Hex.Compact(data); ef = null; return [0x90, 0x00];
                case 0xA4 when p1 == 0x02:
                    var fid = (ushort)((data[0] << 8) | data[1]);
                    if (!dfs[df].TryGetValue(fid, out var f)) return [0x6A, 0x82];
                    ef = f;
                    var size = f.Data?.Length ?? f.Records!.Sum(r => r.Length);
                    return p2 == 0x0C ? [0x90, 0x00] : [.. BerTlv.EncodeConstructed(0x62, BerTlv.Encode(0x80, [(byte)(size >> 8), (byte)size]),
                        BerTlv.Encode(0x82, [f.Records != null ? (byte)0x04 : (byte)0x01]), BerTlv.Encode(0x83, data)), 0x90, 0x00];
                case 0xB0:
                    if (ef?.Data == null) return [0x69, 0x86];
                    if (ef.ContactOnly && iface == CardInterface.Contactless) return [0x69, 0x82];
                    var offset = (p1 << 8) | p2;
                    if (offset >= ef.Data.Length) return [0x6B, 0x00];
                    return [.. ef.Data.Skip(offset).Take(le), 0x90, 0x00];
                case 0xB2:
                    if (ef?.Records == null) return [0x69, 0x81];
                    if (ef.ContactOnly && iface == CardInterface.Contactless) return [0x69, 0x82];
                    return p1 <= ef.Records.Count ? [.. ef.Records[p1 - 1], 0x90, 0x00] : [0x6A, 0x83];
                case 0x22:
                    return [0x69, 0x82];
                default:
                    return [0x6D, 0x00];
            }
        }

        public byte[] Control(uint controlCode, byte[] input) => throw new NotSupportedException();
        public void Reset(bool cold) { }
        public void Dispose() { }
    }
}
