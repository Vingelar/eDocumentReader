using System.Globalization;
using System.Text;
using eDocumentReader.Core.Pki;
using eDocumentReader.Core.Tlv;
using eDocumentReader.Core.Util;

namespace eDocumentReader.Core.Documents;

/// <summary>One decoded value of an e-card file: an attribute of EF.Grunddaten/EF.EHIC, a certificate field, a PKCS#15 entry …</summary>
public sealed record ECardField(string File, string Name, string Value, string? Oid = null, List<string>? Findings = null)
{
    public List<string> Findings { get; init; } = Findings ?? [];
}

/// <summary>An application of the e-card: from EF.DIR and/or the list of known AIDs, with the result of its SELECT.</summary>
public sealed record ECardApplication(byte[] Aid, string Name, string? Label, string? Path, bool InDir, string Purpose)
{
    public string AidHex => Hex.Of(Aid);
    /// <summary>Result of SELECT by AID ("9000", "6A82 …"); null if not tried.</summary>
    public string? SelectResult { get; set; }
    public bool Selected { get; set; }
    /// <summary>Files found in the application (name, size or status).</summary>
    public List<string> Files { get; } = [];
    public string FilesText => string.Join("; ", Files);
}

/// <summary>
/// Austrian e-card (SV-Chipkarte of the Austrian social security). The data model is not published as a standard; it
/// is taken from public descriptions (chipkarte.at, A-SIT/MOCCA smcc, open eCard CIF) and checked against real cards:
/// MF with EF.DIR (records), EF.VERSION (0032), EF.TokenInfo (5032, PKCS#15) and AODF (5037, card PIN/PUK);
/// the applications are DFs selected by AID, signature applications are structured according to PKCS#15 (EF.ODF 5031).
/// </summary>
public static class ECard
{
    public static readonly byte[] AidSvPersonendaten = Hex.Parse("D040000017010101");
    public static readonly byte[] AidSvSignatur = Hex.Parse("D040000017001001");
    public static readonly byte[] AidQualifizierteSignatur = Hex.Parse("D040000017001201");
    public static readonly byte[] AidGewoehnlicheSignatur = Hex.Parse("D040000017001301");
    public static readonly byte[] AidInfoboxen = Hex.Parse("D040000017001801");

    public const ushort FidDir = 0x2F00;
    public const ushort FidAtr = 0x2F01;
    public const ushort FidVersion = 0x0032;
    public const ushort FidTokenInfo = 0x5032;
    public const ushort FidOdf = 0x5031;
    public const ushort FidGrunddaten = 0xEF01;
    public const ushort FidEhic = 0xEF02;

    /// <summary>Applications known from public sources. Files: FIDs read when the application has no EF.ODF (fallback).</summary>
    public static readonly (byte[] Aid, string Name, Func<string> Purpose, ushort[] Files)[] KnownApplications =
    [
        (AidSvPersonendaten, "SV-Personendaten", () => T("Personendaten (EF.Grunddaten), EKVK (EF.EHIC), Status; kontaktbehaftet frei lesbar",
            "Personal data (EF.Grunddaten), EHIC (EF.EHIC), status; freely readable over the contact interface"), [0xEF00, 0xEF01, 0xEF02, 0xEF03, 0xEF04]),
        (AidSvSignatur, "SV-Signatur", () => T("Kartenschlüssel und Zertifikat der Sozialversicherung (Kartenechtheit, Anmeldung im e-card-System)",
            "Card key and certificate of the social security (card authenticity, login to the e-card system)"), [0x2F01, 0x2F02]),
        (AidQualifizierteSignatur, "Qualifizierte Signatur", () => T("Bürgerkarte: qualifizierte Signatur (Schlüssel + QS-Zertifikat, Signatur-PIN). Aktivierung seit 2020 eingestellt",
            "Citizen card: qualified signature (key + QES certificate, signature PIN). Activation discontinued since 2020"), [0xC000, 0xC608]),
        (AidGewoehnlicheSignatur, "Gewöhnliche Signatur", () => T("Bürgerkarte: Authentisierung/Verschlüsselung (Schlüssel + Zertifikat, Karten-PIN). Aktivierung seit 2020 eingestellt",
            "Citizen card: authentication/encryption (key + certificate, card PIN). Activation discontinued since 2020"), [0x2F01, 0x2F02]),
        (AidInfoboxen, "Infoboxen", () => T("Bürgerkarte: Infoboxen (Personenbindung/Identitätslink), nur bei aktivierter Bürgerkarte befüllt",
            "Citizen card: info boxes (identity link), filled only on an activated citizen card"), [0xC001, 0xC002, 0xEF01]),
    ];

    public static string ApplicationName(ReadOnlySpan<byte> aid)
    {
        foreach (var k in KnownApplications) if (aid.SequenceEqual(k.Aid)) return k.Name;
        return T("unbekannte Anwendung", "unknown application");
    }

    /// <summary>Names of the files of the e-card (by FID, where unique in the card's file system).</summary>
    public static string FileName(ushort fid, ReadOnlySpan<byte> aid) => fid switch
    {
        FidDir => "EF.DIR",
        FidAtr when aid.Length == 0 => "EF.ATR",
        FidVersion => "EF.VERSION",
        0x2F02 when aid.Length == 0 => "EF.ICCSN",
        0x2F03 when aid.Length == 0 => "EF.CVC.2F03",
        0x2F04 when aid.Length == 0 => "EF.CVC.2F04",
        FidOdf => "EF.ODF",
        FidTokenInfo => "EF.TokenInfo",
        0x5035 => "EF.PrKDF",
        0x5037 => "EF.AODF",
        0x5038 => "EF.CDF",
        0x5039 => "EF.DODF",
        0xEF00 when aid.SequenceEqual(AidSvPersonendaten) => "EF.DODF",
        FidGrunddaten when aid.SequenceEqual(AidSvPersonendaten) => "EF.Grunddaten",
        FidEhic when aid.SequenceEqual(AidSvPersonendaten) => "EF.EHIC",
        0xEF03 when aid.SequenceEqual(AidSvPersonendaten) => "EF.SV-Personenbindung",
        0xEF04 when aid.SequenceEqual(AidSvPersonendaten) => "EF.Status",
        0x2F01 when aid.SequenceEqual(AidSvSignatur) => "EF.C.SV-Sig",
        0x2F02 when aid.SequenceEqual(AidSvSignatur) => "EF.C.CA.SV-Sig",
        0xC000 => "EF.C.QS",
        0xC608 => "EF.C.CA.QS",
        0x2F01 when aid.SequenceEqual(AidGewoehnlicheSignatur) => "EF.C.GS",
        0x2F02 when aid.SequenceEqual(AidGewoehnlicheSignatur) => "EF.C.CA.GS",
        _ => $"EF {fid:X4}",
    };

    /// <summary>OID → name of the attributes in EF.Grunddaten / EF.EHIC (AttributeList, see <see cref="DecodeAttributes"/>).</summary>
    public static string AttributeName(string oid) => oid switch
    {
        "1.2.40.0.10.1.4.1.1" => T("Sozialversicherungsnummer", "Social security number"),
        "1.2.40.0.10.1.4.1.3" => T("Kartenfolgenummer", "Card sequence number"),
        "1.2.40.0.10.1.4.1.20" => T("Kennnummer des Trägers", "Institution identification code"),
        "1.2.40.0.10.1.4.1.21" => T("Kennnummer des Trägers (numerisch)", "Institution identification number"),
        "1.2.40.0.10.1.4.1.22" => T("Kennnummer der Karte (EKVK)", "Card identification number (EHIC)"),
        "1.2.40.0.10.1.4.1.23" => T("Ablaufdatum (EKVK)", "Expiry date (EHIC)"),
        "1.2.40.0.10.1.4.1.25" => T("Name (EKVK)", "Surname (EHIC)"),
        "1.2.40.0.10.1.4.1.26" => T("Vornamen (EKVK)", "Given names (EHIC)"),
        "1.2.40.0.10.1.4.1.27" => T("Persönliche Kennnummer (EKVK)", "Personal identification number (EHIC)"),
        "1.2.40.0.10.1.4.1.60" => T("Datenobjekt Grunddaten", "Data object Grunddaten"),
        "1.2.40.0.10.1.4.1.62" => T("Datenobjekt EHIC", "Data object EHIC"),
        "1.2.40.0.10.1.4.1.64" => T("Datenobjekt Status", "Data object Status"),
        "2.5.4.3" => T("Name (commonName)", "Common name"),
        "2.5.4.4" => T("Familienname", "Surname"),
        "2.5.4.6" => T("Staat", "Country"),
        "2.5.4.12" => T("Titel", "Title"),
        "2.5.4.42" => T("Vornamen", "Given names"),
        "2.5.4.44" => T("Namenszusatz / akademischer Grad nachgestellt", "Generation qualifier / academic degree (suffix)"),
        "1.3.6.1.5.5.7.9.1" => T("Geburtsdatum", "Date of birth"),
        "1.3.6.1.5.5.7.9.2" => T("Geburtsort", "Place of birth"),
        "1.3.6.1.5.5.7.9.3" => T("Geschlecht", "Gender"),
        "1.3.6.1.5.5.7.9.4" => T("Staatsangehörigkeit", "Country of citizenship"),
        _ => T("unbekanntes Attribut", "unknown attribute"),
    };

    /// <summary>Insurance institutions (code of OID ...4.1.20; public code list of the Austrian social security).</summary>
    public static string? InstitutionName(string code) => code.Trim().ToUpperInvariant() switch
    {
        "1X" or "11" or "12" or "13" or "14" or "15" or "16" or "17" or "18" or "19" => T("ÖGK – Österreichische Gesundheitskasse", "ÖGK – Austrian Health Insurance Fund"),
        "05" or "07" or "09" => "BVAEB",
        "08" => "AUVA",
        "40" or "50" => "SVS",
        "1A" => T("KFA Wien", "KFA Vienna"),
        "4A" or "4B" or "4C" or "4D" or "4E" or "4F" or "5A" or "6A" or "7A" or "8B" or "8C" or "8D" => T("Krankenfürsorgeanstalt", "Health care fund for public employees"),
        "WGKK" or "NGKK" or "NÖGKK" or "BGKK" or "OGKK" or "OÖGKK" or "STGKK" or "KGKK" or "SGKK" or "TGKK" or "VGKK" => T("Gebietskrankenkasse (heute ÖGK)", "Regional health insurance fund (now ÖGK)"),
        "SVA" or "SVB" => T("heute SVS", "now SVS"),
        "BVA" or "VAEB" => T("heute BVAEB", "now BVAEB"),
        _ => null,
    };

    /// <summary>
    /// AttributeList ::= SEQUENCE OF Attribute, Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF ANY }
    /// (EF.Grunddaten and EF.EHIC). Unknown OIDs are shown with their OID, nothing is guessed.
    /// </summary>
    public static List<ECardField> DecodeAttributes(byte[] data, string file)
    {
        var fields = new List<ECardField>();
        BerTlv root;
        try { root = BerTlv.ParseSingle(data); }
        catch (TlvException ex) { fields.Add(new ECardField(file, T("TLV-Fehler", "TLV error"), ex.Message, null, [ex.Message])); return fields; }
        if (root.Tag != 0x30) fields.Add(new ECardField(file, T("Struktur", "Structure"), $"'{root.TagHex}'", null, [T("AttributeList ist keine SEQUENCE '30'.", "AttributeList is not a SEQUENCE '30'.")]));
        foreach (var attribute in root.Children)
        {
            if (attribute.Tag != 0x30 || attribute.Children.Count < 2 || attribute.Children[0].Tag != 0x06)
            {
                fields.Add(new ECardField(file, T("unerwartetes Element", "unexpected element"), Hex.Of(attribute.Encode()), null, [T("Attribut ist nicht SEQUENCE { OID, SET }.", "Attribute is not SEQUENCE { OID, SET }.")]));
                continue;
            }
            var oid = DecodeOid(attribute.Children[0].Value);
            var set = attribute.Children[1];
            IReadOnlyList<BerTlv> values = set.Tag == 0x31 ? set.Children : new[] { set };
            foreach (var v in values)
            {
                var findings = new List<string>();
                if (set.Tag != 0x31) findings.Add(T("Attributwert nicht in SET '31'.", "Attribute value not in a SET '31'."));
                var value = FormatValue(v);
                if (oid == "1.2.40.0.10.1.4.1.20" && InstitutionName(value) is { } inst) value += " – " + inst;
                if (oid == "1.3.6.1.5.5.7.9.3") value += value switch { "M" => T(" (männlich)", " (male)"), "F" => T(" (weiblich)", " (female)"), _ => "" };
                fields.Add(new ECardField(file, AttributeName(oid), value, oid, findings));
            }
        }
        return fields;
    }

    /// <summary>Display text of a universal-class value: strings, times (dd.MM.yyyy), integers, printable OCTET STRINGs.</summary>
    public static string FormatValue(BerTlv v)
    {
        var b = v.Value;
        switch (v.Tag)
        {
            case 0x0C: return Encoding.UTF8.GetString(b);
            case 0x12 or 0x13 or 0x16 or 0x1A: return Encoding.ASCII.GetString(b);
            case 0x14: return Encoding.Latin1.GetString(b);
            case 0x1E: return Encoding.BigEndianUnicode.GetString(b);
            case 0x18 or 0x17: return FormatTime(Encoding.ASCII.GetString(b), v.Tag == 0x17);
            case 0x02: return b.Length <= 8 ? b.Aggregate(0L, (a, x) => (a << 8) | x).ToString(CultureInfo.InvariantCulture) : Hex.Of(b);
            case 0x01: return b is [0] ? "FALSE" : "TRUE";
            case 0x06: return DecodeOid(b);
            case 0x04 when b.Length > 0 && b.All(x => x is >= 0x20 and < 0x7F): return Encoding.ASCII.GetString(b);
            default: return Hex.Of(b);
        }
    }

    private static string FormatTime(string s, bool utcTime)
    {
        var digits = s.TrimEnd('Z');
        if (utcTime && digits.Length >= 6) digits = (int.Parse(digits[..2], CultureInfo.InvariantCulture) < 50 ? "20" : "19") + digits;
        return digits.Length >= 8 && digits[..8].All(char.IsAsciiDigit) ? $"{digits[6..8]}.{digits[4..6]}.{digits[..4]}" : s;
    }

    public static string DecodeOid(ReadOnlySpan<byte> b)
    {
        if (b.Length == 0) return "";
        var parts = new List<string>();
        long v = 0;
        var first = true;
        foreach (var x in b)
        {
            v = (v << 7) | (uint)(x & 0x7F);
            if ((x & 0x80) != 0) continue;
            if (first)
            {
                var a = v < 40 ? 0 : v < 80 ? 1 : 2;
                parts.Add(a.ToString(CultureInfo.InvariantCulture));
                parts.Add((v - 40 * a).ToString(CultureInfo.InvariantCulture));
                first = false;
            }
            else parts.Add(v.ToString(CultureInfo.InvariantCulture));
            v = 0;
        }
        return string.Join('.', parts);
    }

    /// <summary>EF.VERSION record 1: A5 { 53 version (BCD major, minor) , 54 … }.</summary>
    public static string? DecodeVersion(byte[] record)
    {
        try
        {
            var a5 = BerTlv.ParseSingle(record);
            if (a5.Tag != 0xA5 || a5.Find(0x53)?.Value is not [var major, var minor]) return null;
            return $"{major:X}.{minor:X2}";
        }
        catch (TlvException) { return null; }
    }

    /// <summary>
    /// Generation from the ATR historical bytes as MOCCA (STARCOSCard) reads it: in the compact-TLV data, the object
    /// with tag 5 (card issuer's data) carries the generation in its second byte.
    /// </summary>
    public static int? GenerationFromAtr(byte[] atr)
    {
        var hb = AtrHistoricalBytes(atr);
        if (hb is not { Length: > 1 } || hb[0] != 0x80) return null;
        for (var i = 1; i < hb.Length; i++)
        {
            var tag = hb[i] >> 4;
            var len = hb[i] & 0x0F;
            if (tag == 5 && len >= 2 && i + 2 < hb.Length) return hb[i + 2];
            i += len;
        }
        return null;
    }

    private static byte[]? AtrHistoricalBytes(byte[] atr)
    {
        if (atr.Length < 2) return null;
        var k = atr[1] & 0x0F;
        var i = 1;
        var y = atr[1] >> 4;
        while (true)
        {
            var td = 0;
            for (var bit = 0; bit < 4; bit++)
            {
                if ((y & (1 << bit)) == 0) continue;
                i++;
                if (bit == 3) td = atr[i];
            }
            if ((y & 0x8) == 0) break;
            y = td >> 4;
            if (i >= atr.Length) return null;
        }
        return i + 1 + k <= atr.Length ? atr[(i + 1)..(i + 1 + k)] : null;
    }

    /// <summary>Entries of an EF.DIR record: application template '61' with AID '4F', label '50', path '51'.</summary>
    public static (byte[] Aid, string? Label, string? Path)? DecodeDirRecord(byte[] record)
    {
        try
        {
            var t = BerTlv.ParseSingle(record);
            if (t.Tag != 0x61 || t.Find(0x4F) is not { } aid) return null;
            return (aid.Value, t.Find(0x50) is { } l ? Encoding.UTF8.GetString(l.Value) : null, t.Find(0x51) is { } p ? Hex.Compact(p.Value) : null);
        }
        catch (TlvException) { return null; }
    }

    /// <summary>One PKCS#15 object of a directory file (CDF, DODF, PrKDF, AODF): label, object path, OID or key/PIN reference.</summary>
    public sealed record Pkcs15Entry(uint Tag, string? Label, byte[]? Path, string? Oid, int? Reference);

    /// <summary>
    /// Reads the objects of a PKCS#15 directory file (ISO/IEC 7816-15): each object is a SEQUENCE/CHOICE with
    /// CommonObjectAttributes (label UTF8String), class attributes and type attributes '[1]' containing the Path.
    /// </summary>
    public static List<Pkcs15Entry> DecodePkcs15Directory(byte[] data)
    {
        var list = new List<Pkcs15Entry>();
        List<BerTlv> objects;
        try { objects = BerTlv.ParseAll(data); }
        catch (TlvException) { return list; }
        foreach (var o in objects)
        {
            if (o.Tag == 0xFF || o.Children.Count == 0) continue;
            var label = o.Children[0].Find(0x0C) is { } l ? Encoding.UTF8.GetString(l.Value) : null;
            var typeAttributes = o.Children.FirstOrDefault(c => c.Tag == 0xA1);
            var path = typeAttributes == null ? null : FirstPath(typeAttributes);
            var oid = o.Children.Count > 1 && o.Children[1].Find(0x06) is { } oidTlv ? DecodeOid(oidTlv.Value) : null;
            // AODF: PinAttributes '[1]' { SEQUENCE { pinFlags, pinType, minLength, storedLength, maxLength, [0] pinReference '80' … } }
            int? reference = typeAttributes?.FindRecursive(0x80) is { Value.Length: 1 } r ? r.Value[0] : null;
            // PrKDF: CommonKeyAttributes { iD, usage, native, accessFlags, keyReference INTEGER }
            if (reference == null && o.Children.Count > 1 && o.Children[1].FindAll(0x02).LastOrDefault() is { Value.Length: <= 2 } k)
                reference = k.Value.Aggregate(0, (a, x) => (a << 8) | x);
            list.Add(new Pkcs15Entry(o.Tag, label, path, oid, reference));
        }
        return list;
    }

    private static byte[]? FirstPath(BerTlv t)
    {
        foreach (var c in t.Children)
        {
            if (c.Tag == 0x04 && c.Value.Length is >= 2 and <= 16 && c.Value.Length % 2 == 0) return c.Value;
            if (c.IsConstructed && FirstPath(c) is { } p) return p;
        }
        return null;
    }

    /// <summary>EF.ODF: references '[0]'…'[8]' (PrKDF, PuKDF, …, CDF '[4]', DODF '[7]', AODF '[8]') to paths.</summary>
    public static List<(uint Tag, byte[] Path)> DecodeOdf(byte[] data)
    {
        var list = new List<(uint, byte[])>();
        try
        {
            foreach (var r in BerTlv.ParseAll(data))
                if (r.Tag is >= 0xA0 and <= 0xA8 && FirstPath(r) is { } p) list.Add((r.Tag, p));
        }
        catch (TlvException) { }
        return list;
    }

    public static string OdfName(uint tag) => tag switch
    {
        0xA0 => "PrKDF", 0xA1 => "PuKDF", 0xA2 => "PuKDF (trusted)", 0xA3 => "SKDF", 0xA4 => "CDF",
        0xA5 => "CDF (trusted)", 0xA6 => "CDF (useful)", 0xA7 => "DODF", 0xA8 => "AODF", _ => $"'{tag:X2}'",
    };

    /// <summary>TokenInfo (PKCS#15): version, serial number, manufacturer ID, label.</summary>
    public static List<ECardField> DecodeTokenInfo(byte[] data, string file)
    {
        var fields = new List<ECardField>();
        try
        {
            var t = BerTlv.ParseSingle(data);
            foreach (var c in t.Children)
            {
                var name = c.Tag switch
                {
                    0x02 => "version",
                    0x04 => "serialNumber",
                    0x0C => "manufacturerID",
                    0x80 => "label",
                    0x03 => "tokenflags",
                    0xA2 => "supportedAlgorithms",
                    _ => null,
                };
                if (name == null) continue;
                var value = c.Tag == 0x80 ? Encoding.UTF8.GetString(c.Value)
                    : c.Tag == 0xA2 ? string.Join(", ", c.Children.Select(a => a.Find(0x06) is { } o ? DecodeOid(o.Value) : "?"))
                    : FormatValue(c);
                fields.Add(new ECardField(file, "TokenInfo." + name, value));
            }
        }
        catch (TlvException ex) { fields.Add(new ECardField(file, T("TLV-Fehler", "TLV error"), ex.Message)); }
        return fields;
    }

    /// <summary>Image formats that a facial image on a chip would use (ISO/IEC 19794-5 / 39794-5, JPEG, JPEG 2000).</summary>
    public static string? FindImage(byte[] data)
    {
        var s = data.AsSpan();
        if (s.IndexOf(new byte[] { 0xFF, 0xD8, 0xFF }) is var j and >= 0) return T($"JPEG-Signatur bei Offset {j}", $"JPEG signature at offset {j}");
        if (s.IndexOf(new byte[] { 0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20 }) is var p and >= 0) return T($"JPEG-2000-Signatur bei Offset {p}", $"JPEG 2000 signature at offset {p}");
        if (s.IndexOf(new byte[] { 0xFF, 0x4F, 0xFF, 0x51 }) is var c and >= 0) return T($"JPEG-2000-Codestream bei Offset {c}", $"JPEG 2000 codestream at offset {c}");
        if (s.IndexOf("FAC\0"u8) is var f and >= 0) return T($"ISO/IEC 19794-5-Kopf 'FAC' bei Offset {f}", $"ISO/IEC 19794-5 header 'FAC' at offset {f}");
        return null;
    }

    /// <summary>MF files outside PKCS#15 found by the FID scan (see docs/ECard.md).</summary>
    public static readonly ushort[] MfExtraFiles = [0x2F02, 0x2F03, 0x2F04];

    /// <summary>Fields of a card-verifiable certificate (BSI TR-03110-3) stored on the card.</summary>
    public static IEnumerable<ECardField> DescribeCvCertificate(CvCertificate c, string file)
    {
        yield return new ECardField(file, "CV-Zertifikat: Certification Authority Reference (CAR)", c.Car);
        yield return new ECardField(file, "CV-Zertifikat: Certificate Holder Reference (CHR)", c.Chr);
        yield return new ECardField(file, T("CV-Zertifikat: Schlüsselalgorithmus", "CV certificate: key algorithm"), c.PublicKey.Oid, c.PublicKey.Oid);
        yield return new ECardField(file, T("CV-Zertifikat: Rolle (CHAT)", "CV certificate: role (CHAT)"), c.DescribeAuthorization(), c.ChatOid);
        yield return new ECardField(file, T("CV-Zertifikat: gültig", "CV certificate: valid"), $"{c.EffectiveDate:dd.MM.yyyy} – {c.ExpirationDate:dd.MM.yyyy}", null, c.Findings.Count > 0 ? [.. c.Findings] : null);
    }

    /// <summary>Generic ASN.1 tag names for the file tree.</summary>
    public static string? TagName(uint tag) => tag switch
    {
        0x01 => "BOOLEAN", 0x02 => "INTEGER", 0x03 => "BIT STRING", 0x04 => "OCTET STRING", 0x05 => "NULL", 0x06 => "OBJECT IDENTIFIER",
        0x0C => "UTF8String", 0x12 => "NumericString", 0x13 => "PrintableString", 0x16 => "IA5String", 0x17 => "UTCTime", 0x18 => "GeneralizedTime",
        0x30 => "SEQUENCE", 0x31 => "SET",
        0x61 => T("Application template (EF.DIR)", "Application template (EF.DIR)"), 0x4F => "AID", 0x50 => T("Anwendungsbezeichnung", "Application label"),
        0x51 => T("Pfad", "Path"), 0x73 => T("Diskretionäre Daten", "Discretionary data"),
        0x62 => "FCP", 0x6F => "FCI", 0x80 => T("Dateigröße", "File size"), 0x82 => T("Dateideskriptor", "File descriptor"), 0x83 => T("Datei-ID", "File identifier"),
        0x84 => T("DF-Name", "DF name"), 0x8A => "Life cycle status", 0xAB => T("Zugriffsregeln (erweitert)", "Security attributes (expanded)"),
        0xA5 => T("Proprietär", "Proprietary"), 0x53 => T("Version / Diskretionäre Daten", "Version / discretionary data"),
        0x5A => T("Kartennummer", "Card number"),
        0x7F21 => T("CV-Zertifikat", "CV certificate"), 0x7F4E => "Certificate Body", 0x5F29 => "Certificate Profile Identifier",
        0x42 => "Certification Authority Reference", 0x7F49 => "Public Key", 0x5F20 => "Certificate Holder Reference",
        0x7F4C => "Certificate Holder Authorization Template", 0x5F25 => "Certificate Effective Date", 0x5F24 => "Certificate Expiration Date",
        0x5F37 => T("Signatur", "Signature"),
        _ => null,
    };
}
