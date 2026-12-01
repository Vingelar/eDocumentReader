using System.Text;
using eDocumentReader.Core.Apdu;
using eDocumentReader.Core.Crypto;
using eDocumentReader.Core.Logging;
using eDocumentReader.Core.Protocols;
using eDocumentReader.Core.Pki;
using eDocumentReader.Core.Tlv;
using eDocumentReader.Core.Transport;
using eDocumentReader.Core.Util;
using Org.BouncyCastle.X509;

namespace eDocumentReader.Core.Documents;

public sealed class ECardReadResult
{
    public List<EmrtdFile> Files { get; } = [];
    public List<ReadStep> Steps { get; } = [];
    public List<ECardField> Fields { get; } = [];
    public List<ECardApplication> Applications { get; } = [];
    public List<(string File, X509Certificate Certificate)> Certificates { get; } = [];
    public CardInterface Interface { get; set; }
    public string? Version { get; set; }
    public int? Generation { get; set; }
    /// <summary>"PACE (…)" if the reading ran under secure messaging, otherwise null.</summary>
    /// <summary>Statement on the facial image: found in which file, or why not.</summary>
    public string ImageStatement { get; set; } = string.Empty;
    public bool ImageFound { get; set; }
    /// <summary>Personal data could not be read because the card demanded an authentication ('6982').</summary>
    public bool PersonalDataProtected { get; set; }

    public IEnumerable<ECardField> PersonFields => Fields.Where(f => f.File.EndsWith("EF.Grunddaten", StringComparison.Ordinal) || f.File.EndsWith("EF.EHIC", StringComparison.Ordinal));
}

/// <summary>
/// Reads the Austrian e-card: MF files, EF.DIR, every application by AID and the files its PKCS#15 structure
/// (EF.ODF → CDF, DODF, PrKDF, AODF) or the known file list names. Read-only: no VERIFY, no key use, no write.
/// </summary>
public sealed class ECardReader(CardChannel channel)
{
    /// <summary>Le for READ BINARY / READ RECORD chunks; below 256 so that a secure messaging response fits.</summary>
    private const int Chunk = 0xDF;

    public Action<ReadProgress>? Progress { get; set; }

    private IApduChannel ch = channel;
    private ECardReadResult result = new();
    private readonly HashSet<string> readPaths = [];
    private long imageCandidateSize;
    private string? imageCandidate;

    public ECardReadResult Read(CancellationToken ct = default)
    {
        result = new ECardReadResult { Interface = channel.Transport.Interface };
        readPaths.Clear();
        ch = channel;
        var log = channel.Logger;
        var contactless = result.Interface == CardInterface.Contactless;
        log.Info(LogCategory.Protocol, T($"e-card lesen ({(contactless ? "kontaktlos" : "kontaktbehaftet")})", $"Reading the e-card ({(contactless ? "contactless" : "contact")})"));

        result.Generation = ECard.GenerationFromAtr(channel.Transport.Atr);
        Step(T("Karte", "Card"), StepOutcome.Success, T($"{(contactless ? "kontaktlos (ISO/IEC 14443)" : "kontaktbehaftet (ISO/IEC 7816-3)")}, Protokoll {channel.Transport.Protocol}{(result.Generation is { } g ? $", Generation G{g} (ATR)" : "")}",
            $"{(contactless ? "contactless (ISO/IEC 14443)" : "contact (ISO/IEC 7816-3)")}, protocol {channel.Transport.Protocol}{(result.Generation is { } g2 ? $", generation G{g2} (ATR)" : "")}"));

        if (contactless) ContactlessAccess(ct);

        // MF: EF.DIR, EF.ATR, EF.VERSION, EF.TokenInfo, AODF
        ct.ThrowIfCancellationRequested();
        Report(T("Master File", "Master file"));
        var mf = Transmit(new CommandApdu(0x00, 0xA4, 0x00, 0x0C, [0x3F, 0x00]), "SELECT MF");
        if (!mf.Status.IsSuccess) Step("SELECT MF", StepOutcome.Warning, $"{mf.Status} {mf.Status.Description}");

        var dir = ReadEf(ECard.FidDir, "MF", []);
        if (dir.Data != null) DecodeDir(dir);
        else Step("EF.DIR", StepOutcome.Warning, dir.Detail);
        var atr = ReadEf(ECard.FidAtr, "MF", []);
        if (atr.Data != null) AddRecordsAsFields(atr);
        var version = ReadEf(ECard.FidVersion, "MF", []);
        if (version.Records?.FirstOrDefault() is { } v && ECard.DecodeVersion(v) is { } ver)
        {
            result.Version = ver;
            result.Fields.Add(new ECardField(version.File, T("Version des Kartenbetriebssystems/Datenmodells", "Version of the card data model"), ver));
        }
        var tokenInfo = ReadEf(ECard.FidTokenInfo, "MF", []);
        if (tokenInfo.Data != null) result.Fields.AddRange(ECard.DecodeTokenInfo(tokenInfo.Data, tokenInfo.File));
        var aodf = ReadEf(0x5037, "MF", []);
        if (aodf.Data != null) AddPkcs15Fields(aodf, ECard.DecodePkcs15Directory(aodf.Data), isAodf: true);
        ReadMfExtras(ct);

        // Applications: EF.DIR first, then the known AIDs it does not list
        foreach (var known in ECard.KnownApplications)
        {
            if (result.Applications.Any(a => a.Aid.AsSpan().SequenceEqual(known.Aid))) continue;
            result.Applications.Add(new ECardApplication(known.Aid, known.Name, null, null, false, known.Purpose()));
        }
        foreach (var app in result.Applications.ToList())
        {
            ct.ThrowIfCancellationRequested();
            ReadApplication(app, ct);
        }
        // Applications the card does not have (6A82) and EF.DIR does not list are not shown as applications.
        result.Applications.RemoveAll(a => !a.InDir && !a.Selected);

        if (result.PersonalDataProtected)
            Step(T("Personendaten", "Personal data"), StepOutcome.Failed, contactless
                ? T("kontaktlos geschützt (6982): die e-card gibt EF.Grunddaten/EF.EHIC kontaktlos nur nach einer Authentisierung frei, die berechtigten Lesern (GINO) vorbehalten ist. Kontaktbehaftet sind die Daten ohne PIN lesbar.",
                    "protected over the contactless interface (6982): the e-card releases EF.Grunddaten/EF.EHIC contactlessly only after an authentication reserved to authorised readers (GINO). Over the contact interface the data are readable without PIN.")
                : T("geschützt (6982) – unerwartet im Kontaktbetrieb", "protected (6982) – unexpected over the contact interface"));

        ImageCheck();
        return result;
    }

    // ---------------------------------------------------------------- contactless access

    private void ContactlessAccess(CancellationToken ct)
    {
        var log = channel.Logger;
        Report("EF.CardAccess");
        byte[]? cardAccess = null;
        try { cardAccess = new FileReader(channel) { Cancellation = ct }.ReadBySfi(Lds.SfiCardAccess, "EF.CardAccess"); }
        catch (FileReadException ex) { log.Info(LogCategory.Protocol, T($"EF.CardAccess nicht vorhanden ({ex.Message})", $"EF.CardAccess not present ({ex.Message})")); }

        if (cardAccess == null)
        {
            // Diagnosis only: MSE:SET AT for PACE (CAN) changes no retry counter and shows whether the chip accepts a PACE start at all.
            var mse = Transmit(new CommandApdu(0x00, 0x22, 0xC1, 0xA4, [.. BerTlv.Encode(0x80, Hex.Parse("04007F00070202040202")), .. BerTlv.Encode(0x83, [0x02])]),
                T("MSE:SET AT PACE (Diagnose)", "MSE:SET AT PACE (diagnosis)"));
            Step(T("Zugriffsschutz kontaktlos", "Contactless access protection"), StepOutcome.NotSupported,
                T($"kein EF.CardAccess, also kein PACE nach ICAO 9303/BSI TR-03110 mit CAN; MSE:SET AT für PACE → {mse.Status} {mse.Status.Description}. Die personenbezogenen Dateien verlangen eine Authentisierung, die nur berechtigte Leser (GINO) durchführen.",
                    $"no EF.CardAccess, hence no PACE according to ICAO 9303/BSI TR-03110 with CAN; MSE:SET AT for PACE → {mse.Status} {mse.Status.Description}. The personal files demand an authentication only authorised readers (GINO) perform."));
            channel.Transmit(new CommandApdu(0x00, 0xA4, 0x00, 0x0C, [0x3F, 0x00]), "SELECT MF");
            return;
        }

        // The e-cards examined offer no PACE: contactless access is a terminal authentication with certificates of the
        // Austrian CV PKI (MF 2F04), reserved to GINO readers. Should a card ever offer EF.CardAccess, it is reported, not used.
        result.Files.Add(new EmrtdFile("EF.CardAccess", Lds.SfiCardAccess, 0, cardAccess, 0x011C));
        string detail;
        try { detail = string.Join("; ", SecurityInfos.Parse(cardAccess).OfType<PaceInfo>().Select(EmrtdReader.DescribePace)); }
        catch (Exception ex) when (ex is not OperationCanceledException) { detail = T($"nicht dekodierbar: {ex.Message}", $"cannot be decoded: {ex.Message}"); }
        Step("EF.CardAccess", StepOutcome.Warning, T($"unerwartet vorhanden (bisher keine e-card mit PACE bekannt), PACE wird nicht ausgeführt: {detail}",
            $"unexpectedly present (no e-card with PACE known so far), PACE is not performed: {detail}"));
        channel.Transmit(new CommandApdu(0x00, 0xA4, 0x00, 0x0C, [0x3F, 0x00]), "SELECT MF");
    }

    // ---------------------------------------------------------------- applications

    private void ReadApplication(ECardApplication app, CancellationToken ct)
    {
        Report(app.Name);
        var sel = Transmit(new CommandApdu(0x00, 0xA4, 0x04, 0x00, app.Aid, 256), $"SELECT {app.Name}");
        app.SelectResult = $"{sel.Status} {sel.Status.Description}";
        app.Selected = sel.Status.IsSuccess;
        if (!app.Selected)
        {
            if (app.InDir) Step($"SELECT {app.Name}", StepOutcome.Warning, app.SelectResult);
            return;
        }
        var dfFid = Fcp(sel.Data).Fid;
        var dfPath = dfFid is { } d ? new byte[] { 0x3F, 0x00, (byte)(d >> 8), (byte)d } : null;
        if (sel.Data.Length > 0) result.Files.Add(new EmrtdFile($"{app.Name}/FCI", 0, 0, sel.Data, dfFid));
        Step($"SELECT {app.Name}", StepOutcome.Success, $"AID {app.AidHex}{(dfFid is { } f ? $", DF {f:X4}" : "")}") ;

        // PKCS#15: EF.ODF names the directory files, those name the objects (certificates, data objects, keys, PINs).
        var odf = ReadEf(ECard.FidOdf, app.Name, app.Aid, app, quietIfMissing: true);
        var objects = new List<(string Kind, ECard.Pkcs15Entry Entry)>();
        if (odf.Data != null)
        {
            foreach (var (tag, path) in ECard.DecodeOdf(odf.Data))
            {
                result.Fields.Add(new ECardField(odf.File, ECard.OdfName(tag), PathText(path)));
                var df = ReadPath(path, app, dfPath, ECard.OdfName(tag));
                if (df?.Data == null) continue;
                var entries = ECard.DecodePkcs15Directory(df.Data);
                AddPkcs15Fields(df, entries, isAodf: tag == 0xA8);
                objects.AddRange(entries.Select(e => (ECard.OdfName(tag), e)));
            }
            foreach (var (kind, e) in objects.Where(o => o.Kind is "CDF" or "DODF" && o.Entry.Path != null))
            {
                ct.ThrowIfCancellationRequested();
                var file = ReadPath(e.Path!, app, dfPath, e.Label);
                if (file?.Data == null) continue;
                if (kind == "CDF") DecodeCertificate(file);
                else DecodeDataObject(file, e.Oid);
            }
        }
        // Known files that the PKCS#15 structure does not name (or no EF.ODF at all): e.g. EF.SV-Personenbindung.
        var known = ECard.KnownApplications.FirstOrDefault(k => k.Aid.AsSpan().SequenceEqual(app.Aid));
        foreach (var fid in known.Files ?? [])
        {
            ct.ThrowIfCancellationRequested();
            if (dfPath != null && readPaths.Contains(PathKey([.. dfPath, (byte)(fid >> 8), (byte)fid]))) continue;
            var file = ReadEf(fid, app.Name, app.Aid, app, quietIfMissing: true, dfPath: dfPath);
            if (file.Data == null) continue;
            switch (ECard.FileName(fid, app.Aid))
            {
                case "EF.DODF":
                    AddPkcs15Fields(file, ECard.DecodePkcs15Directory(file.Data), isAodf: false);
                    break;
                case "EF.Grunddaten" or "EF.EHIC" or "EF.Status":
                    DecodeDataObject(file, null);
                    break;
                case "EF.SV-Personenbindung":
                    DecodeSignedData(file);
                    break;
                default:
                    if (file.Data.Length > 0 && file.Data[0] == 0x30) DecodeCertificate(file);
                    break;
            }
        }
    }

    /// <summary>Reads the EF at a PKCS#15 path: relative (FID in the current DF) or absolute from the MF.</summary>
    private EfResult? ReadPath(byte[] path, ECardApplication app, byte[]? dfPath, string? label)
    {
        if (path.Length == 2) return ReadEf((ushort)((path[0] << 8) | path[1]), app.Name, app.Aid, app, dfPath: dfPath);
        if (dfPath != null && path.Length == dfPath.Length + 2 && path.AsSpan(0, dfPath.Length).SequenceEqual(dfPath))
            return ReadEf((ushort)((path[^2] << 8) | path[^1]), app.Name, app.Aid, app, dfPath: dfPath);
        if (readPaths.Contains(PathKey(path))) return null;
        // Absolute path outside the application: SELECT MF and the DFs on the way, then the EF; afterwards back into the application.
        if (path.Length < 4 || path[0] != 0x3F || path[1] != 0x00) return null;
        var ok = Transmit(new CommandApdu(0x00, 0xA4, 0x00, 0x0C, [0x3F, 0x00]), "SELECT MF").Status.IsSuccess;
        for (var i = 2; ok && i < path.Length - 2; i += 2)
            ok = Transmit(new CommandApdu(0x00, 0xA4, 0x01, 0x0C, path[i..(i + 2)]), $"SELECT DF {Hex.Compact(path[i..(i + 2)])}").Status.IsSuccess;
        EfResult? r = null;
        if (ok)
        {
            byte[] parentAid = path.Length == 4 ? [] :result.Applications.FirstOrDefault(a => a.Path != null && path.Length >= 6 && a.Path.Equals(Hex.Compact(path[2..4]), StringComparison.OrdinalIgnoreCase))?.Aid ?? [];
            var parentName = path.Length == 4 ? "MF" : parentAid.Length > 0 ? ECard.ApplicationName(parentAid) : "DF " + Hex.Compact(path[2..^2]);
            r = ReadEf((ushort)((path[^2] << 8) | path[^1]), parentName, parentAid, null, dfPath: path[..^2], label: label);
        }
        Transmit(new CommandApdu(0x00, 0xA4, 0x04, 0x0C, app.Aid), $"SELECT {app.Name}");
        return r;
    }

    // ---------------------------------------------------------------- file access

    private sealed record EfResult(string File, ushort Fid, byte[]? Data, List<byte[]>? Records, string Detail, StatusWord? Status);

    private sealed record FcpInfo(ushort? Fid, int? Size, int? Descriptor)
    {
        public bool IsRecordFile => Descriptor is { } d && (d & 0x38) != 0x38 && (d & 0x07) is >= 2 and <= 6;
    }

    private static FcpInfo Fcp(byte[] data)
    {
        try
        {
            var t = BerTlv.ParseSingle(data);
            if (t.Tag is not (0x62 or 0x6F)) return new FcpInfo(null, null, null);
            var fid = t.Find(0x83)?.Value is [var a, var b] ? (ushort?)((a << 8) | b) : null;
            var sizeTlv = t.Find(0x80) ?? t.Find(0x81);
            int? size = sizeTlv is { Value.Length: > 0 and <= 4 } s ? s.Value.Aggregate(0, (x, y) => (x << 8) | y) : null;
            int? descriptor = t.Find(0x82)?.Value is { Length: > 0 } dd ? dd[0] : null;
            return new FcpInfo(fid, size, descriptor);
        }
        catch (TlvException) { return new FcpInfo(null, null, null); }
    }

    /// <summary>SELECT EF by FID in the current DF (P1='02', FCP requested), then READ BINARY or READ RECORD by the file descriptor.</summary>
    private EfResult ReadEf(ushort fid, string dfName, byte[] aid, ECardApplication? app = null, bool quietIfMissing = false, byte[]? dfPath = null, string? label = null)
    {
        var name = ECard.FileName(fid, aid);
        var file = $"{dfName}/{name}";
        var key = PathKey([.. dfPath ?? (aid.Length == 0 ? [0x3F, 0x00] : []), (byte)(fid >> 8), (byte)fid]);
        if (dfPath != null || aid.Length == 0) readPaths.Add(key);
        Report(file);
        var sel = Transmit(new CommandApdu(0x00, 0xA4, 0x02, 0x04, [(byte)(fid >> 8), (byte)fid], 256), $"SELECT {file}");
        if (!sel.Status.IsSuccess)
        {
            var missing = sel.Status.Value is 0x6A82;
            if (!missing) Step(Read(file), StepOutcome.Warning, $"SELECT {sel.Status} {sel.Status.Description}");
            else if (!quietIfMissing) channel.Logger.Info(LogCategory.Protocol, T($"{file}: nicht vorhanden", $"{file}: not present"));
            if (!missing) app?.Files.Add($"{name}: {sel.Status}");
            return new EfResult(file, fid, null, null, $"SELECT {sel.Status} {sel.Status.Description}", sel.Status);
        }
        var fcp = Fcp(sel.Data);
        if (fcp.Size is { } announced && announced > imageCandidateSize) { imageCandidateSize = announced; imageCandidate = file; }
        List<byte[]>? records = null;
        byte[]? data;
        StatusWord? error;
        if (fcp.IsRecordFile)
        {
            (records, error) = ReadRecords(file);
            data = records?.SelectMany(r => r).ToArray();
        }
        else (data, error) = ReadBinary(file, fcp.Size);

        string sizeText = fcp.Size is { } sz ? $"{sz} Bytes" : "";
        if (data == null || (data.Length == 0 && error != null))
        {
            var protectedFile = error?.Value is 0x6982 or 0x6985;
            if (protectedFile && (name is "EF.Grunddaten" or "EF.EHIC")) result.PersonalDataProtected = true;
            var detail = T($"vorhanden{(sizeText.Length > 0 ? $" ({sizeText})" : "")}, Lesen: {error} {error?.Description}", $"present{(sizeText.Length > 0 ? $" ({sizeText})" : "")}, read: {error} {error?.Description}");
            // Failed only for the personal data; other protected files (certificates, CVCs) are expected to be closed contactlessly.
            Step(Read(file), protectedFile && name is "EF.Grunddaten" or "EF.EHIC" ? StepOutcome.Failed : StepOutcome.Warning, detail);
            app?.Files.Add($"{name}{(sizeText.Length > 0 ? $" ({sizeText})" : "")}: {error}");
            return new EfResult(file, fid, null, null, detail, error);
        }
        result.Files.Add(new EmrtdFile(file, 0, 0, data, fid));
        var what = records != null ? T($"{records.Count} Record(s), {data.Length} Bytes", $"{records.Count} record(s), {data.Length} bytes") : $"{data.Length} Bytes";
        Step(Read(file), StepOutcome.Success, what + (label != null ? $" – {label}" : ""));
        app?.Files.Add($"{name} ({what})");
        return new EfResult(file, fid, data, records, what, null);
    }

    private static string Read(string file) => T("Lesen ", "Read ") + file;

    private (byte[]? Data, StatusWord? Error) ReadBinary(string file, int? size)
    {
        var data = new List<byte>();
        while (size == null || data.Count < size)
        {
            var want = size is { } s ? Math.Min(Chunk, s - data.Count) : Chunk;
            var r = Transmit(new CommandApdu(0x00, 0xB0, (byte)(data.Count >> 8), (byte)data.Count, null, want), $"READ BINARY {file} @{data.Count}");
            if (!r.Status.IsCompleted)
            {
                // '6B00' / '6282': offset beyond / end of file reached (ISO/IEC 7816-4 Table 6) – without a size from the FCP this is the end.
                if (data.Count > 0 && r.Status.Value is 0x6B00 or 0x6282) break;
                return (data.Count > 0 ? [.. data] : null, r.Status);
            }
            data.AddRange(r.Data);
            if (r.Data.Length < want || r.Status.Value == 0x6282 || data.Count > 0x7FFF - Chunk) break;
        }
        return ([.. data], null);
    }

    private (List<byte[]>? Records, StatusWord? Error) ReadRecords(string file)
    {
        var records = new List<byte[]>();
        for (var n = 1; n <= 254; n++)
        {
            var r = Transmit(new CommandApdu(0x00, 0xB2, (byte)n, 0x04, null, 256), $"READ RECORD {file} #{n}");
            if (r.Status.Value is 0x6A83 or 0x6282 && r.Data.Length == 0) break;
            if (!r.Status.IsCompleted) return records.Count > 0 ? (records, null) : (null, r.Status);
            records.Add(r.Data);
        }
        return (records, null);
    }

    private ResponseApdu Transmit(CommandApdu c, string label)
    {
        var r = ch.Transmit(c, label);
        // A SELECT that fails leaves the current DF unchanged (ISO/IEC 7816-4 11.2.2); nothing to restore here.
        return r;
    }

    private static string PathKey(byte[] path) => Hex.Compact(path).ToUpperInvariant();

    private static string PathText(byte[] path) => string.Join("/", path.Chunk(2).Select(p => Hex.Compact(p)));

    // ---------------------------------------------------------------- decoding

    private void DecodeDir(EfResult dir)
    {
        foreach (var record in dir.Records ?? [dir.Data!])
        {
            if (ECard.DecodeDirRecord(record) is not { } e) continue;
            var known = ECard.KnownApplications.FirstOrDefault(k => k.Aid.AsSpan().SequenceEqual(e.Aid));
            var name = known.Aid != null ? known.Name : e.Label ?? ECard.ApplicationName(e.Aid);
            result.Applications.Add(new ECardApplication(e.Aid, name, e.Label, e.Path, true, known.Purpose?.Invoke() ?? T("nicht dokumentiert", "not documented")));
            result.Fields.Add(new ECardField(dir.File, T("Anwendung", "Application"), $"{Hex.Of(e.Aid)}  „{e.Label}“{(e.Path != null ? $", DF {e.Path}" : "")}"));
        }
        Step("EF.DIR", StepOutcome.Success, T($"{result.Applications.Count} Anwendung(en): ", $"{result.Applications.Count} application(s): ") + string.Join(", ", result.Applications.Select(a => a.Label ?? a.Name)));
    }

    /// <summary>
    /// Further MF files found by the FID scan: 2F02 card serial number (tag 5A, older generation, contact) and
    /// 2F03/2F04 card-verifiable certificates of the Austrian terminal authentication PKI (new generation).
    /// </summary>
    private void ReadMfExtras(CancellationToken ct)
    {
        foreach (var fid in ECard.MfExtraFiles)
        {
            ct.ThrowIfCancellationRequested();
            var file = ReadEf(fid, "MF", [], quietIfMissing: true);
            if (file.Data is not { Length: > 0 } data) continue;
            try
            {
                var tlv = BerTlv.ParseSingle(data);
                if (tlv.Tag == 0x5A)
                    result.Fields.Add(new ECardField(file.File, T("Kartenseriennummer (Tag 5A)", "Card serial number (tag 5A)"), Hex.Compact(tlv.Value)));
                else if (tlv.Tag == 0x7F21)
                    result.Fields.AddRange(ECard.DescribeCvCertificate(new CvCertificate(data), file.File));
                else
                    result.Fields.Add(new ECardField(file.File, T($"Daten (Tag {tlv.TagHex})", $"Data (tag {tlv.TagHex})"), Hex.Compact(tlv.Value)));
            }
            catch (Exception ex) when (ex is TlvException or FormatException or ArgumentException)
            {
                result.Fields.Add(new ECardField(file.File, T("Daten (nicht dekodierbar)", "Data (not decodable)"), Hex.Compact(data), Findings: [ex.Message]));
            }
        }
    }

    private void AddRecordsAsFields(EfResult file)
    {
        var n = 0;
        foreach (var r in file.Records ?? [file.Data!])
            result.Fields.Add(new ECardField(file.File, $"Record {++n}", Hex.Of(r)));
    }

    private void AddPkcs15Fields(EfResult file, List<ECard.Pkcs15Entry> entries, bool isAodf)
    {
        foreach (var e in entries)
        {
            var kind = e.Tag switch { 0x30 when isAodf => "PIN", 0x30 => T("Objekt", "Object"), 0xA0 or 0xA1 => T("Objekt", "Object"), _ => $"'{e.Tag:X2}'" };
            var parts = new List<string>();
            if (e.Path is { } p) parts.Add(T("Pfad ", "path ") + PathText(p));
            if (e.Oid != null) parts.Add("OID " + e.Oid + (ECard.AttributeName(e.Oid) is var n && !n.StartsWith(T("unbekannt", "unknown"), StringComparison.Ordinal) ? $" ({n})" : ""));
            if (e.Reference is { } r) parts.Add((isAodf ? T("PIN-Referenz ", "PIN reference ") : T("Referenz ", "reference ")) + $"{r:X2}");
            result.Fields.Add(new ECardField(file.File, $"{kind} „{e.Label}“", string.Join(", ", parts)));
        }
    }

    private void DecodeDataObject(EfResult file, string? oid)
    {
        var kind = oid switch
        {
            "1.2.40.0.10.1.4.1.60" => "EF.Grunddaten",
            "1.2.40.0.10.1.4.1.62" => "EF.EHIC",
            "1.2.40.0.10.1.4.1.64" => "EF.Status",
            _ => file.File[(file.File.LastIndexOf('/') + 1)..],
        };
        if (kind == "EF.Status")
        {
            if (file.Records is { Count: 0 }) result.Fields.Add(new ECardField(file.File, T("Status", "Status"), T("keine Einträge", "no entries")));
            else AddRecordsAsFields(file);
            return;
        }
        if (file.Data is not { Length: > 0 } d) return;
        result.Fields.AddRange(ECard.DecodeAttributes(d, file.File));
    }

    private void DecodeCertificate(EfResult file)
    {
        try
        {
            var cert = new X509CertificateParser().ReadCertificate(file.Data!);
            if (cert == null) return;
            result.Certificates.Add((file.File, cert));
            result.Fields.Add(new ECardField(file.File, T("Zertifikat: Inhaber", "Certificate: subject"), cert.SubjectDN.ToString()));
            result.Fields.Add(new ECardField(file.File, T("Zertifikat: Aussteller", "Certificate: issuer"), cert.IssuerDN.ToString()));
            result.Fields.Add(new ECardField(file.File, T("Zertifikat: Seriennummer", "Certificate: serial number"), cert.SerialNumber.ToString(16).ToUpperInvariant()));
            result.Fields.Add(new ECardField(file.File, T("Zertifikat: gültig", "Certificate: valid"), $"{cert.NotBefore:dd.MM.yyyy} – {cert.NotAfter:dd.MM.yyyy}"));
            result.Fields.Add(new ECardField(file.File, T("Zertifikat: Schlüssel", "Certificate: key"), Oids.Name(cert.SubjectPublicKeyInfo.Algorithm.Algorithm.Id) + " / " + Oids.Name(cert.SigAlgOid)));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.Fields.Add(new ECardField(file.File, T("Zertifikat", "Certificate"), T($"nicht dekodierbar: {ex.Message}", $"cannot be decoded: {ex.Message}")));
        }
    }

    /// <summary>EF.SV-Personenbindung (activated citizen card): a CMS SignedData; shows content type and signers.</summary>
    private void DecodeSignedData(EfResult file)
    {
        try
        {
            var cms = new Org.BouncyCastle.Cms.CmsSignedData(file.Data!);
            result.Fields.Add(new ECardField(file.File, "CMS SignedData", Oids.Name(cms.SignedContentType.Id)));
            foreach (X509Certificate c in cms.GetCertificates().EnumerateMatches(null))
                result.Fields.Add(new ECardField(file.File, T("Signaturzertifikat", "Signer certificate"), c.SubjectDN.ToString()));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.Fields.Add(new ECardField(file.File, T("Inhalt", "Content"), T($"{file.Data!.Length} Bytes, kein CMS ({ex.Message})", $"{file.Data!.Length} bytes, no CMS ({ex.Message})")));
        }
    }

    private void ImageCheck()
    {
        foreach (var f in result.Files)
        {
            if (ECard.FindImage(f.Data) is not { } hit) continue;
            result.ImageFound = true;
            result.ImageStatement = T($"Bilddaten in {f.Name}: {hit}", $"Image data in {f.Name}: {hit}");
            Step(T("Lichtbild im Chip", "Photo in the chip"), StepOutcome.Success, result.ImageStatement);
            return;
        }
        var largest = imageCandidate != null ? T($" Größte gefundene Datei: {imageCandidate} ({imageCandidateSize} Bytes).", $" Largest file found: {imageCandidate} ({imageCandidateSize} bytes).") : "";
        result.ImageStatement = T("Kein Lichtbild im Chip: keine gelesene Datei enthält JPEG-, JPEG-2000- oder ISO/IEC-19794-5-Bilddaten. Das Foto ist nur per Lasergravur auf den Kartenkörper aufgebracht." + largest,
            "No photo in the chip: no file read contains JPEG, JPEG 2000 or ISO/IEC 19794-5 image data. The photo is only laser-engraved on the card body." + largest);
        Step(T("Lichtbild im Chip", "Photo in the chip"), StepOutcome.NotSupported, result.ImageStatement);
    }

    private void Step(string name, StepOutcome outcome, string detail)
    {
        result.Steps.Add(new ReadStep(name, outcome, detail));
        channel.Logger.Info(LogCategory.Protocol, $"{name}: {detail}");
    }

    private void Report(string stage) => Progress?.Invoke(new ReadProgress(stage));
}
