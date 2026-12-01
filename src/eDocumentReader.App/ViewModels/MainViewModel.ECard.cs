using System.Collections.ObjectModel;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using eDocumentReader.Core.Documents;
using eDocumentReader.Core.Logging;
using eDocumentReader.Core.Transport;

namespace eDocumentReader.App.ViewModels;

/// <summary>Austrian e-card: freely readable over the contact interface, contactless only applications and structure.</summary>
public sealed partial class MainViewModel
{
    public ObservableCollection<ECardField> ECardFields { get; } = [];
    public ObservableCollection<ECardField> ECardPersonFields { get; } = [];
    public ObservableCollection<ECardApplication> ECardApplications { get; } = [];
    [ObservableProperty] private string eCardSummary = string.Empty;

    private bool CanReadECard() => !IsReading && SelectedReader != null;

    [RelayCommand(CanExecute = nameof(CanReadECard))]
    private async Task ReadECard()
    {
        if (!IsConnected) Connect();
        if (Channel == null) return;

        IsReading = true;
        ClearResult();
        readCancellation = new CancellationTokenSource();
        var ct = readCancellation.Token;
        var channel = Channel;
        var started = DateTime.Now;
        try
        {
            var reader = new ECardReader(channel) { Progress = p => dispatcher.BeginInvoke(() => ReadStage = p.Stage) };
            var result = await Task.Run(() => reader.Read(ct), ct);
            ShowECardResult(result);
            StatusText = T($"e-card gelesen in {(DateTime.Now - started).TotalSeconds:F1} s – {result.Applications.Count} Anwendung(en), {result.Files.Count} Datei(en)",
                $"e-card read in {(DateTime.Now - started).TotalSeconds:F1} s – {result.Applications.Count} application(s), {result.Files.Count} file(s)");
        }
        catch (OperationCanceledException)
        {
            StatusText = T("Lesen abgebrochen", "Reading cancelled");
        }
        catch (Exception ex)
        {
            StatusText = T($"Lesen fehlgeschlagen: {ex.Message}", $"Reading failed: {ex.Message}");
            ReadSteps.Add(StepItem.From(new ReadStep(T("Lesen", "Read"), StepOutcome.Failed, ex.Message), -1));
            Logger.Error(LogCategory.Application, T($"e-card lesen fehlgeschlagen: {ex.Message}", $"Reading the e-card failed: {ex.Message}"));
        }
        finally
        {
            IsReading = false;
            ReadStage = string.Empty;
            ReadProgress = 0;
            readCancellation.Dispose();
            readCancellation = null;
        }
    }

    private void ShowECardResult(ECardReadResult result)
    {
        lastFiles = result.Files;
        foreach (var s in result.Steps) ReadSteps.Add(StepItem.From(s, -1));
        foreach (var f in result.Files) FileNodes.Add(FileNode.FromFile(f, ECard.TagName));
        foreach (var f in result.Fields) ECardFields.Add(f);
        foreach (var f in result.PersonFields) ECardPersonFields.Add(f);
        foreach (var a in result.Applications) ECardApplications.Add(a);
        ECardSummary = BuildECardSummary(result);
        SecurityReport = BuildECardReport(result);
    }

    private static string BuildECardSummary(ECardReadResult r)
    {
        var sb = new StringBuilder();
        sb.Append(r.Interface == CardInterface.Contactless ? T("Kontaktlos", "Contactless") : T("Kontaktbehaftet", "Contact"));
        if (r.Generation is { } g) sb.Append($", G{g}");
        if (r.Version != null) sb.Append(T($", Datenmodell {r.Version}", $", data model {r.Version}"));
        sb.AppendLine();
        sb.AppendLine(r.PersonalDataProtected
            ? T("Personendaten kontaktlos geschützt (6982) – für die Personendaten die Karte in einen Kontaktleser stecken.", "Personal data protected over the contactless interface (6982) – insert the card into a contact reader for the personal data.")
            : r.PersonFields.Any() ? T("Personendaten ohne PIN gelesen.", "Personal data read without PIN.") : T("Keine Personendaten gelesen.", "No personal data read."));
        sb.Append(r.ImageStatement);
        return sb.ToString();
    }

    private static string BuildECardReport(ECardReadResult result)
    {
        var sb = new StringBuilder();
        sb.AppendLine(T("=== e-card (österreichische Sozialversicherung) ===", "=== e-card (Austrian social security) ==="));
        foreach (var s in result.Steps) sb.AppendLine($"{Symbol(s.Outcome)} {s.Name}: {s.Detail}");
        sb.AppendLine();
        sb.AppendLine(T("=== Anwendungen ===", "=== Applications ==="));
        foreach (var a in result.Applications)
        {
            sb.AppendLine($"{a.AidHex}  {a.Name}{(a.Label != null && a.Label != a.Name ? $" („{a.Label}“)" : "")}{(a.InDir ? "" : T(" – nicht in EF.DIR", " – not in EF.DIR"))}");
            sb.AppendLine("    " + a.Purpose);
            if (a.Files.Count > 0) sb.AppendLine("    " + a.FilesText);
        }
        sb.AppendLine();
        sb.AppendLine(T("=== Zertifikate ===", "=== Certificates ==="));
        foreach (var (file, cert) in result.Certificates)
        {
            sb.AppendLine(file + ":");
            sb.AppendLine(Indent(SecurityObject.Describe(cert)));
        }
        if (result.Certificates.Count == 0) sb.AppendLine(T("keine lesbar", "none readable"));
        // The certificates are shown, not verified: the e-card has no Passive Authentication and the SV root is not in the PKI store.
        sb.AppendLine(T("Hinweis: Die Zertifikate werden angezeigt, nicht gegen einen Vertrauensanker geprüft. Die Personendaten der e-card sind nicht signiert; die Echtheit der Karte prüft das e-card-System online mit dem SV-Signaturschlüssel.",
            "Note: the certificates are shown, not verified against a trust anchor. The personal data of the e-card are not signed; the e-card system checks the card online with the SV signature key."));
        sb.AppendLine();
        sb.AppendLine(T("=== Lichtbild ===", "=== Photo ==="));
        sb.AppendLine(result.ImageStatement);
        return sb.ToString();
    }

    private void ClearECard()
    {
        ECardFields.Clear();
        ECardPersonFields.Clear();
        ECardApplications.Clear();
        ECardSummary = string.Empty;
    }
}
