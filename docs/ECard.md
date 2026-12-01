# Österreichische e-card – Aufbau, Anwendungen, Zugriff

Zusammenfassung der Recherche und der Messungen an zwei echten Karten (November 2026), Grundlage des Tabs
**e-card (AT)**. Ein öffentlicher Standard für das Datenmodell existiert nicht; die Angaben stammen aus

- chipkarte.at (SVC, Betreiber des e-card-Systems): „Sicherheit und Daten“, „NFC“, FAQ zum Foto,
- dem Bürgerkarten-Client MOCCA (`at.gv.egiz.smcc.STARCOSCard`, A-SIT/EGIZ): AIDs, FIDs, PIN-Referenzen,
- der Kartenerkennung von open eCard (`CompleteTree.kt`: e-card G3/G4 über EF.DIR-Record 4),
- dem Vorprojekt `ECardReader` (Attribut-OIDs, Trägercodes),
- eigenen APDU-Mitschnitten: Karte A kontaktbehaftet (Smartmouse, Datenmodell 1.20, fünf Anwendungen),
  Karte B kontaktlos (ACR122, ATR-Generation G6, Datenmodell 1.30, zwei Anwendungen).

## Dateisystem

```
MF 3F00
├── EF.DIR       2F00  linear, ein Record je Anwendung (Template 61: 4F AID, 50 Bezeichnung, 51 DF-Pfad)
├── EF.ATR       2F01  linear (nur neue Generation): E0 Puffer, 43, 46, 47 Kartenfähigkeiten, 7F66 Extended Length
├── EF.VERSION   0032  linear, Record 1: A5 { 53 Version (z. B. 01 20 = 1.20), 54 … }
├── EF.TokenInfo 5032  PKCS#15 TokenInfo, Label „e-card“, Algorithmen ECDSA-SHA256 u. a.
├── EF.AODF      5037  PKCS#15: „Karten-PIN“ (Referenz 01), „Karten-PUK“ (02, nur alte Generation)
├── EF.ICCSN     2F02  5A <Kartenseriennummer> (kontaktbehaftet lesbar, kontaktlos 6982)
├── EF.CVC       2F03  231 Bytes, auch kontaktbehaftet gesperrt (6982) (nur neue Generation; vermutlich weiteres CV-Zertifikat)
├── EF.CVC       2F04  CV-Zertifikat nach BSI TR-03110 (nur neue Generation, kontaktbehaftet und kontaktlos frei lesbar), siehe unten
├── weitere      0202 (6982), ECCC, EF5E, FC00–FC02 (nur neue Generation; Inhalt/Zweck unbekannt, nicht gelesen)
├── DF 3F01  SV-Personendaten      D0 40 00 00 17 01 01 01
│   ├── EF00  EF.DODF  Grunddaten → EF01 (OID 1.2.40.0.10.1.4.1.60), EHIC → EF02 (…62), Status → EF04 (…64)
│   ├── EF01  EF.Grunddaten    transparent, AttributeList
│   ├── EF02  EF.EHIC          transparent, AttributeList (Europäische Krankenversicherungskarte)
│   ├── EF03  EF.SV-Personenbindung (nur bei aktivierter Bürgerkarte)
│   └── EF04  EF.Status        linear, auf beiden Karten leer
├── DF 3F02  SV-Signatur           D0 40 00 00 17 00 10 01
│   ├── 5031 EF.ODF → PrKDF 5035 („SV-Signaturschlüssel“, Ref. 82), CDF 5038, DODF 3F00/3F01/EF00
│   ├── 2F01 EF.C.SV-Sig      kartenindividuelles Zertifikat (neue Generation: ECC-Schlüssel, von der RSA-CA signiert,
│   │                          20 Jahre gültig; Inhaber-CN „SV<Nummer>:PN“), kontaktbehaftet lesbar
│   └── 2F02 EF.C.CA.SV-Sig   CA „Hauptverband oesterr. Sozialvers. / SV CA“ (RSA, gültig 2009–2044)
├── DF 3F04  Qualifizierte Signatur D0 40 00 00 17 00 12 01   (nur alte Generation)
│   └── 5031 EF.ODF → PrKDF („QS-Schlüssel“, Signatur-PIN 81), CDF (C000 QS-Zertifikat, C608 CA), DODF 3F06/5039
├── DF 3F05  Gewöhnliche Signatur  D0 40 00 00 17 00 13 01   (nur alte Generation)
│   └── 5031 EF.ODF → PrKDF („Gewöhnlicher Signaturschlüssel“), CDF (2F01 Zertifikat, 2F02 CA)
└── DF 3F06  Infoboxen             D0 40 00 00 17 00 18 01   (nur alte Generation)
```

AttributeList ::= SEQUENCE OF SEQUENCE { OBJECT IDENTIFIER, SET OF Wert }.

| OID | Bedeutung | Typ auf der Karte |
|---|---|---|
| 1.2.40.0.10.1.4.1.1 | Sozialversicherungsnummer | NumericString |
| 1.2.40.0.10.1.4.1.3 | Kartenfolgenummer | INTEGER |
| 2.5.4.42 / 2.5.4.4 | Vornamen / Familienname (bei Sonderzeichen zweimal: mit und ohne Diakritika) | UTF8String |
| 2.5.4.12 / 2.5.4.44 | Titel vorangestellt / nachgestellt | UTF8String |
| 1.3.6.1.5.5.7.9.1 | Geburtsdatum | GeneralizedTime |
| 1.3.6.1.5.5.7.9.3 | Geschlecht (M/F) | PrintableString |
| 2.5.4.6 | Staat (EKVK) | PrintableString |
| 1.2.40.0.10.1.4.1.20 / .21 | Träger (Code, z. B. „1X“ ÖGK) / Trägernummer (EKVK) | OCTET STRING / NumericString |
| 1.2.40.0.10.1.4.1.22 / .23 | Kartennummer / Ablaufdatum (EKVK) | NumericString / GeneralizedTime |
| 1.2.40.0.10.1.4.1.25 / .26 / .27 | Name / Vornamen / persönliche Kennnummer (EKVK) | UTF8String / NumericString |

## Anwendungen und ihre Nutzbarkeit

| Anwendung | Zweck | Nutzbar ohne e-card-System? |
|---|---|---|
| SV-Personendaten | Stammdaten und EKVK in Klartext; keine medizinischen Daten, kein Versicherungsstatus (der wird online geprüft) | **Ja, kontaktbehaftet ohne PIN lesbar.** Kontaktlos gesperrt. Daten sind nicht signiert – kein Echtheitsnachweis. |
| SV-Signatur | Kartenschlüssel (ECC/RSA) + Zertifikat der Sozialversicherung. Damit weist die Karte gegenüber dem e-card-System ihre Echtheit nach (Anmeldung beim Arzt, ELGA-Kontaktbestätigung) | Zertifikate lesbar (kontaktlos nur die CA). Die Schlüsselnutzung (INTERNAL AUTHENTICATE / PSO) ist ohne Freischaltung durch das e-card-System bzw. GINO nicht vorgesehen; der Leser führt sie nicht aus. |
| Qualifizierte Signatur | Bürgerkarte: qualifizierte elektronische Signatur | Aktivierung seit 1.1.2020 eingestellt; auf nicht aktivierten Karten fehlen Zertifikate (6A82). Neue Karten haben die Anwendung nicht mehr. Nachfolger: ID Austria. |
| Gewöhnliche Signatur | Bürgerkarte: Authentisierung/Verschlüsselung | wie oben |
| Infoboxen | Bürgerkarte: Personenbindung/Identitätslink | wie oben; auf der Testkarte leer |

Auf der Karte gibt es keine Anwendung zur Speicherung medizinischer Daten, Notfalldaten, Rezepte o. Ä.

## Kontaktlos (NFC) und PACE

- Seit Oktober 2020 sind alle neu ausgegebenen e-cards NFC-fähig (chipkarte.at). Laut SVC können sie „ausschließlich
  von dazu berechtigten Kartenlesern (GINO)“ kontaktlos gelesen werden; die Kommunikation ist verschlüsselt.
- Messung an Karte B: Kein EF.CardAccess (SFI 1C → 6A82), also **kein PACE nach ICAO 9303 / BSI TR-03110 mit CAN**.
  Ein `MSE:SET AT` für PACE wird mit `6982` abgelehnt, bevor überhaupt ein Passwort ins Spiel kommt. Die FCPs der
  Personendaten-Dateien enthalten schnittstellenabhängige Zugriffsregeln (`A3 { 91 01 01 … }` kontaktbehaftet frei,
  sonst ein Authentisierungs-Template `AB { 9E 01 03, 7F72 …, 5F71 … }`). Die Authentisierung führen nur die GINO-Leser
  (mit ihrem eigenen Geheimnis/Zertifikat) durch; sie ist nicht öffentlich dokumentiert.
- Die neue Generation trägt im MF (2F04) ein **CV-Zertifikat nach BSI TR-03110**: CAR `ATAutRCA100001`,
  CHR `ATAutCA100001`, Schlüssel ECDSA-SHA256 (`0.4.0.127.0.7.2.2.2.2.3`), CHAT mit einer österreichischen OID unter
  `1.2.40.0.10.1.4.1` und Rechten `40 00`, gültig 27.04.2019–27.04.2044. Das ist die Zwischen-CA einer eigenen
  österreichischen Terminal-Authentisierungs-PKI („AT Aut Root CA“ → „AT Aut CA“). Daraus folgt: Der kontaktlose
  Zugang beruht auf einer **Terminal-Authentisierung mit Terminalzertifikaten** dieser PKI (so wie EAC bei
  Reisepässen), nicht auf PACE mit CAN. Die Terminalzertifikate und Schlüssel liegen in den GINO-Lesern; ohne sie
  bleiben die Personendaten kontaktlos verschlossen.
- Kontaktlos lesbar sind dennoch: EF.DIR, EF.ATR, EF.VERSION, EF.TokenInfo, EF.AODF, alle PKCS#15-Verzeichnisse und das
  CA-Zertifikat der SV-Signatur sowie das CV-Zertifikat 2F04. Gesperrt (6982): EF.ICCSN, 2F03, EF.Grunddaten, EF.EHIC, EF.Status, das kartenindividuelle
  SV-Signaturzertifikat.
- Die e-card hat keinen CAN; der Leser fragt deshalb keinen ab und führt kein PACE aus. Bietet eine künftige Karte doch
  EF.CardAccess an, meldet der Leser das als Warnung.

## Lichtbild

Das Foto wird per Lasergravur schwarz-weiß auf den Kartenkörper aufgebracht (chipkarte.at). **Im Chip ist es nicht
gespeichert:** Keine lesbare Datei enthält JPEG-, JPEG-2000- oder ISO/IEC-19794-5-Daten, und ein Scan aller 65 536
Datei-IDs (SELECT mit FCP – die Dateigröße steht auch bei kontaktlos gesperrten Dateien in der FCP) fand keine Datei,
die groß genug für ein Gesichtsbild wäre; die größte Datei ist das CA-Zertifikat mit 1436 Bytes. Gescannt wurden auf
der alten Karte SV-Personendaten (3F01) und Infoboxen (3F06), auf der neuen Karte SV-Personendaten (3F01) und das MF.
Die Aussage auf chipkarte.at, „alle am Kartenkörper aufgedruckten Daten“ seien „zusätzlich am Chip gespeichert“,
bezieht sich demnach auf die Textdaten. Der Leser prüft jede gelesene Datei auf Bildsignaturen und meldet das Ergebnis
im Schritt „Lichtbild im Chip“.

## Bedienung

Tab **e-card (AT)** → *e-card lesen*. Die Verbindung zum gewählten Leser wird bei Bedarf aufgebaut. Ergebnis:
Personendaten/EKVK, Anwendungstabelle (EF.DIR, SELECT-Ergebnis, Zweck, Dateien), alle Daten mit OID; die Dateien
erscheinen im Tab *Dateien*, die Zertifikate im Tab *Sicherheit*. Der Leser schreibt nichts, prüft keine PIN und nutzt
keinen Schlüssel.

Kommandozeile: `eDocumentReader.Probe ecard <Leser> [--values]` (ohne `--values` werden Personendaten nur als
Länge ausgegeben), `eDocumentReader.Probe scan <Leser> <AID|MF> [von] [bis]` für den FID-Scan.
