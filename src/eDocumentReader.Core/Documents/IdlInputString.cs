namespace eDocumentReader.Core.Documents;

/// <summary>
/// IDL input string printed inside an SAI (ISO/IEC 18013-3 8.3.2.2, 8.5.4, 8.7.3), entered as printed. Its first
/// character names the protocol: '1' = BAP configuration 1, with or without PACE; 'P' = PACE stand-alone. The rest
/// is a free value of A–Z, a–z, 0–9, '-' and '&lt;' without spaces. The whole string is the BAP key seed input
/// (Kseed = SHA-1(input string)[0..15]) and the PACE password with reference 01. An IDL MRZ is the special case
/// where the value is characters 3–29 of the MRZ (8.3.2.5); see <see cref="IdlMrz"/>.
/// </summary>
public sealed record IdlInputString(string Value)
{
    /// <summary>Upper bound of the eIDL applet and the native OS (prefix included).</summary>
    public const int MaxLength = 64;

    public const char ConfigBap1 = '1';
    public const char ConfigPaceOnly = 'P';

    /// <summary>'1' = BAP configuration 1 (PACE possible as well), 'P' = PACE only.</summary>
    public char Configuration => Value[0];

    public bool PaceOnly => Configuration == ConfigPaceOnly;

    private static bool Allowed(char c) => c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '<';

    /// <summary>Problem of a text as input string, or null when it is one.</summary>
    public static string? Problem(string text)
    {
        var t = text.Trim();
        if (t.Length < 2) return T("SAI-Input-String: Protokoll-Kennzeichen und Wert erwartet (ISO/IEC 18013-3 8.3.2.2).", "SAI input string: protocol character and value expected (ISO/IEC 18013-3 8.3.2.2).");
        if (t[0] is not (ConfigBap1 or ConfigPaceOnly))
            return T("SAI-Input-String: erstes Zeichen „1“ (BAP) oder „P“ (nur PACE) erwartet, wie aufgedruckt (ISO/IEC 18013-3 8.5.4, 8.7.3).", "SAI input string: first character '1' (BAP) or 'P' (PACE only) expected, as printed (ISO/IEC 18013-3 8.5.4, 8.7.3).");
        if (t.Length > MaxLength) return T($"SAI-Input-String: höchstens {MaxLength} Zeichen.", $"SAI input string: at most {MaxLength} characters.");
        if (t.Skip(1).FirstOrDefault(c => !Allowed(c)) is var bad && bad != default)
            return T($"SAI-Input-String: Zeichen „{bad}“ nicht erlaubt; erlaubt sind A–Z, a–z, 0–9, - und < (ISO/IEC 18013-3 8.3.2.2).", $"SAI input string: character '{bad}' not allowed; allowed are A–Z, a–z, 0–9, - and < (ISO/IEC 18013-3 8.3.2.2).");
        return null;
    }

    public static bool LooksLikeInputString(string text) => Problem(text) == null;

    public static IdlInputString Parse(string text) =>
        Problem(text) is { } p ? throw new FormatException(p) : new IdlInputString(text.Trim());
}
