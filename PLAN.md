# Umsetzungsplan für BIND Admin

Grundlage ist die [Produktspezifikation](docs/SPEC.md). M1 und M2 entsprechen den ersten beiden Abnahmestufen der SPEC. M3 bis M5 decken gemeinsam den vollständigen Betrieb ab.

Die Angaben in **k Tokens** schätzen den Arbeitskontext je Task aus relevanten Quellen, Tests, Handbuchabschnitten und Diagnoseausgaben. Richtwert sind höchstens rund **200k Tokens pro Task**. Bei größerem Bedarf zuerst an einer testbaren Schnittstelle teilen. Eng gekoppelte Aufgaben dürfen mit einer kurzen Begründung über dem Richtwert liegen. Die genannten IDs sind Voraussetzungen für den jeweiligen Task. Unabhängige Tasks können parallel bearbeitet werden. Pro Task gelten ein Branch und ein PR nach [AGENTS.md](AGENTS.md).

## Aufgabenstatus

**20 von 34 Aufgaben erledigt.**

- [x] [T1.1 · Isolierte BIND-Testumgebung](#t11--isolierte-bind-testumgebung)
- [x] [T1.2 · BIND-Anbindung und Pfadgrenzen](#t12--bind-anbindung-und-pfadgrenzen)
- [x] [T1.3 · Konten-Backends und erster Administrator](#t13--konten-backends-und-erster-administrator)
- [x] [T1.4 · Anwendungslayout und Lokalisierung](#t14--anwendungslayout-und-lokalisierung)
- [x] [T1.5 · HTTP-Anmeldung, Rechte und Journal](#t15--http-anmeldung-rechte-und-journal)
- [x] [T1.6 · Include-Graph und Zoneninventar](#t16--include-graph-und-zoneninventar)
- [x] [T1.7 · Übersicht und lesbare Konfiguration](#t17--übersicht-und-lesbare-konfiguration)
- [x] [T2.1 · Gezielte Änderungen an Zonendeklarationen](#t21--gezielte-änderungen-an-zonendeklarationen)
- [x] [T2.2 · Masterfiles und RRset-Regeln](#t22--masterfiles-und-rrset-regeln)
- [x] [T2.3 · Entwurfsrevisionen und Vorschau](#t23--entwurfsrevisionen-und-vorschau)
- [x] [T2.4 · Kandidaten mit BIND prüfen](#t24--kandidaten-mit-bind-prüfen)
- [x] [T2.5 · Dateitransaktion und Wiederanlauf](#t25--dateitransaktion-und-wiederanlauf)
- [x] [T2.6 · SOA-Serial für statische Zonen](#t26--soa-serial-für-statische-zonen)
- [x] [T2.7 · Aktivieren, verifizieren und zurückrollen](#t27--aktivieren-verifizieren-und-zurückrollen)
- [x] [T2.8 · Arbeitsablauf für statische Zonen im Browser](#t28--arbeitsablauf-für-statische-zonen-im-browser)
- [ ] [T2.9 · Typisierte RRsets und Quelltextmodus](#t29--typisierte-rrsets-und-quelltextmodus)
- [ ] [T3.1 · Geprüfter Quelltexteditor für Konfiguration](#t31--geprüfter-quelltexteditor-für-konfiguration)
- [ ] [T3.2 · Strukturierte Server- und View-Einstellungen](#t32--strukturierte-server--und-view-einstellungen)
- [ ] [T3.3 · Logging, Statistikkanäle und Zugriffsrichtlinien](#t33--logging-statistikkanäle-und-zugriffsrichtlinien)
- [ ] [T3.4 · Secondary-Zonen und Transferaktionen](#t34--secondary-zonen-und-transferaktionen)
- [ ] [T3.5 · Weitere klassische Zonentypen und `in-view`](#t35--weitere-klassische-zonentypen-und-in-view)
- [ ] [T3.6 · Catalog Zones und Response Policy Zones](#t36--catalog-zones-und-response-policy-zones)
- [ ] [T4.1 · Dynamische Primary-Zonen über DNS UPDATE](#t41--dynamische-primary-zonen-über-dns-update)
- [ ] [T4.2 · Inline-Signing und freigegebene Quellzonen](#t42--inline-signing-und-freigegebene-quellzonen)
- [ ] [T4.3 · DNSSEC-Policies, Trust Anchors, Status und DS-Export](#t43--dnssec-policies-trust-anchors-status-und-ds-export)
- [ ] [T4.4 · Unterstützte DNSSEC-Schlüsseloperationen](#t44--unterstützte-dnssec-schlüsseloperationen)
- [ ] [T4.5 · Konfigurationsprüfung, Cache und DNS-Diagnose](#t45--konfigurationsprüfung-cache-und-dns-diagnose)
- [ ] [T4.6 · Protokolle und Statistiken](#t46--protokolle-und-statistiken)
- [x] [T4.7 · Optionale systemd-Dienststeuerung](#t47--optionale-systemd-dienststeuerung)
- [x] [T5.1 · Benutzer- und Sitzungsverwaltung](#t51--benutzer--und-sitzungsverwaltung)
- [x] [T5.2 · App-Schema und dauerhafter Verlauf](#t52--app-schema-und-dauerhafter-verlauf)
- [x] [T5.3 · Durchsuchbarer Änderungsverlauf](#t53--durchsuchbarer-änderungsverlauf)
- [x] [T5.4 · Debian-Installation und Betreiberanleitung](#t54--debian-installation-und-betreiberanleitung)
- [ ] [T5.5 · Freigabematrix und vollständige Abnahme](#t55--freigabematrix-und-vollständige-abnahme)

## M1 · Einlesen und Betriebssicht

**Abnahme.** Auf einer isolierten Trixie-Instanz zeigt die App nach der Anmeldung den Include-Graphen, Views, Zonen und den BIND-Status. Die Anmeldung funktioniert mit SQLite und PostgreSQL 19. Navigation, Sprache und Farbschema funktionieren in Chromium.

### T1.1 · Isolierte BIND-Testumgebung

**Kontext** 40–75k · **Voraussetzungen** keine

Eine reproduzierbare Trixie-Umgebung mit `named`, Prüfwerkzeugen, lokalem RNDC-Kanal und Testdaten für Includes, mehrere Views und Primary-Zonen einrichten. Ein Integrations-Smoke-Test startet die Instanz, prüft die Konfiguration, ruft den Status ab und beantwortet eine DNS-Abfrage auf isolierten Ports und Pfaden. Die Umgebung kann mit dem gepflegten Trixie-Paket und der Referenzversion aus der SPEC betrieben werden.

### T1.2 · BIND-Anbindung und Pfadgrenzen

**Kontext** 85–135k · **Voraussetzungen** T1.1

Ein eigenes Go-Paket für Dateizugriffe und Prozessaufrufe einführen. Debian-Vorgaben, Pfad-Overrides, Arbeitsverzeichnis, erlaubte Lese- und Schreibwurzeln, App-Zustand, RNDC-Verbindung und Unit aus der Dienstkonfiguration auflösen. Setup-Proben liefern installierte Version, erreichbaren Kontrollkanal, ausführbare Werkzeuge, Pfadrechte und verfügbare Funktionen. Tests prüfen Include- und Symlink-Auflösung innerhalb der Freigaben, die Ablehnung von Zugriffen außerhalb der Freigaben sowie geprüfte Prozessargumente, Zeitlimits und Ausgabegrenzen.

### T1.3 · Konten-Backends und erster Administrator

**Kontext** 65–105k · **Voraussetzungen** keine

`deicod/auth` für lokale Konten, Passwortprüfung, Sitzungen und sein eigenes Schema anbinden. SQLite über `modernc.org/sqlite` ist der Standard. PostgreSQL 19+ nutzt das vorhandene pgx-Backend. Ein lokaler CLI-Befehl richtet den ersten Administrator ein. Integrationstests prüfen die Einrichtung und Authentifizierung auf beiden Backends.

### T1.4 · Anwendungslayout und Lokalisierung

**Kontext** 75–125k · **Voraussetzungen** keine

Die shadcn-templ-Sidebar mit Übersicht, Konfiguration, Zonen, Betrieb und Verwaltung in templ integrieren. Mobiler Drawer, Kopfleiste, Breadcrumbs und Kontomenü ergänzen die Navigation. Hell, Dunkel und System sowie gespeicherte Sprache und Sidebar-Zustand umsetzen. UI, Formularfehler und Aktionsmeldungen mit `go-i18n/v2` und dem versionierten Tool `goi18n` lokalisieren. Die Sprachwahl hat Vorrang vor `Accept-Language`, Englisch ist der Fallback, und `lang` folgt der aufgelösten Sprache. Technische Direktiven, DNS-Typen und bereinigte Originaldiagnosen behalten ihre Schreibweise. Chromium prüft Tastaturbedienung, Fokusführung und Menü- und Drawer-Interaktion unter der Nonce-CSP.

### T1.5 · HTTP-Anmeldung, Rechte und Journal

**Kontext** 90–140k · **Voraussetzungen** T1.3, T1.4

Anmeldung, Abmeldung und Sitzungscookies mit `HttpOnly`, `SameSite` und `Secure` im HTTPS-Betrieb umsetzen. Rollen, Objektfreigaben und CSRF für HTML-Formulare, Datastar und Betriebsanfragen zentral serverseitig prüfen. Loopback als Standard und den explizit konfigurierten HTTPS-Proxy berücksichtigen. Gemeinsame strukturierte Journalereignisse erfassen Änderungen und fehlgeschlagene Aktionen mit Akteur, Zeitpunkt, Ziel, Aktion und Ergebnis. HTTP-Tests prüfen die Rollen- und CSRF-Grenzen sowie die Behandlung vertraulicher Werte.

### T1.6 · Include-Graph und Zoneninventar

**Kontext** 95–145k · **Voraussetzungen** T1.2

`namedconf` für konkrete Syntax und `namedzone` für typisierte Blöcke anbinden. Includes an ihren Quellpositionen, Views, Zonendeklarationen, Quellen, Typen und effektive Optionen erfassen. Zonen durch View, Klasse und kanonischen Zonennamen identifizieren. Fixtures prüfen verschachtelte Includes, unbekannte Direktiven, Fehler mit Quelldatei und Position sowie gleichnamige Zonen in unterschiedlichen Views.

### T1.7 · Übersicht und lesbare Konfiguration

**Kontext** 85–140k · **Voraussetzungen** T1.5, T1.6

Servergerenderte Übersichten für Konfiguration und Zonen mit Suche und Filtern bereitstellen. Die installierte Version anzeigen und `rndc status`, `rndc zonestatus` und freigegebene Quellen für letzte Ladefehler, geladene Serials, Transfers und DNSSEC zusammenführen. Datastar ergänzt Statusaktualisierung und Teilantworten. Tests prüfen Sichtbarkeit nach Rolle, Status pro View und verständliche Meldungen bei fehlenden Voraussetzungen.

## M2 · Erster Schreibworkflow für statische Primary-Zonen

**Abnahme.** Auf Trixie eine statische Vorwärts- oder Reverse-Zone anlegen oder importieren, einen RRset ändern, Diff und Prüfergebnis ansehen und anwenden. Anschließend stimmen geladene Serial und DNS-Antwort. Integrationstests mit echten BIND-Werkzeugen decken ungültige Eingaben, externe Änderungen, Reload-Fehler und Wiederherstellung ab.

### T2.1 · Gezielte Änderungen an Zonendeklarationen

**Kontext** 80–130k · **Voraussetzungen** T1.6

Vorgeschlagene Dateiedits zum Anlegen, Importieren und Entfernen statischer Primary-Zonen erzeugen. Zone, View, Klasse, Quelldatei und Pfad zum Masterfile eindeutig auflösen. Roundtrip-Tests prüfen bytegenau erhaltene Includes, Kommentare und unbekannte Direktiven, auch innerhalb eines bearbeiteten bekannten Blocks.

### T2.2 · Masterfiles und RRset-Regeln

**Kontext** 105–165k · **Voraussetzungen** T1.6

Mit `miekg/dns` Namen, RDATA und RRsets lesen und prüfen. Ein positionsbezogener Edit erhält `$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`, Kommentare und unveränderte Textbereiche. Mehrdeutige Record-Positionen führen zum Quelltextmodus. Tests prüfen einheitliche TTL, CNAME-Regeln, Apex-SOA und -NS, Zugehörigkeit zur Zone und Includes innerhalb der Pfadfreigaben.

### T2.3 · Entwurfsrevisionen und Vorschau

**Kontext** 80–135k · **Voraussetzungen** T1.7, T2.1, T2.2

Mehrere Änderungen zu einem Entwurf zusammenfassen. Basisrevisionen der betroffenen Dateien und gegebenenfalls die aktive Serial erfassen. Die Vorschau zeigt einen maskierten Diff, betroffene Views und Zonen sowie die geplante Betriebsaktion. Tests prüfen nachvollziehbare Diffs bei mehreren Änderungen und die Maskierung in Diff, Diagnose und Browserdaten.

### T2.4 · Kandidaten mit BIND prüfen

**Kontext** 110–170k · **Voraussetzungen** T2.3

Temporäre Kandidaten mit der effektiven BIND-Arbeitsumgebung, Include-Auflösung und Zugriffssicht erstellen. `named-checkconf`, `named-checkconf -z` und `named-checkzone` ausführen und bereinigte Diagnosen mit Datei und Zeile an den Entwurf binden. Trixie-Tests vergleichen relative und absolute Includes, Zugriffsfehler und defekte Konfiguration oder Masterfiles mit dem erwarteten BIND-Verhalten.

### T2.5 · Dateitransaktion und Wiederanlauf

**Kontext** 130–185k · **Voraussetzungen** T2.4

Anwenden pro Instanz serialisieren und die Basisrevisionen unter der Sperre erneut prüfen. Konflikte liefern eine neue Vorschau. Geschützte Sicherungen, vorgesehene Besitzer und Berechtigungen, atomare Ersetzung je Datei und einen dauerhaften Wiederherstellungsstand umsetzen. Beim Entfernen einer Zonendeklaration bleibt das Masterfile zunächst gesichert verfügbar. Start und Tests erkennen offene Vorgänge nach einem Abbruch zwischen Dateiersetzungen.

### T2.6 · SOA-Serial für statische Zonen

**Kontext** 60–105k · **Voraussetzungen** T2.5

Die neue Serial nach RFC 1982 aus den relevanten Datei- und Live-Ständen bestimmen. Die Vorschau zeigt die vorgeschlagene Serial. Unter der Sperre wird geprüft, ob sie durch zwischenzeitliche Änderungen erneut bestimmt und zur Vorschau vorgelegt werden muss. Tests decken den Übergang am Ende des Serialraums und abweichende Datei- und Live-Stände ab.

### T2.7 · Aktivieren, verifizieren und zurückrollen

**Kontext** 140–195k · **Voraussetzungen** T2.6

Je nach geprüfter Änderung `rndc reconfig`, gezieltes `rndc reload` oder beide ausführen. Anschließend den Zustand in der richtigen View beobachten, für statische Primary-Zonen einschließlich geladener Serial und DNS-Antwort. Im Fehlerfall Datei- und Laufzeitstand getrennt erfassen, den vorherigen Inhalt wiederherstellen und seine Aktivierung prüfen oder konkrete Schritte zur manuellen Wiederherstellung anzeigen. Bei bereits veröffentlichter Serial erfolgt die Wiederherstellung mit einer neuen, höheren Serial. Integrationstests decken Reload-Fehler und Wiederanlauf nach einem Abbruch während der Aktivierung ab.

### T2.8 · Arbeitsablauf für statische Zonen im Browser

**Kontext** 115–170k · **Voraussetzungen** T2.7

Anlegen, Import, Export und Entfernen sowie RRset-Tabelle mit Suche und Basis-Editor für Typ, Owner, TTL und RDATA anbinden. Mehrere RRsets können im selben Entwurf geändert werden. Vorschau, Dateidiagnosen, Konflikte, Aktivierung und Ergebnis in HTML-Formularen und Datastar-Teilantworten darstellen. Bestätigungen nennen Ziel, View und Auswirkung. Statusmeldungen sind für Screenreader zugänglich. Der Ende-zu-Ende-Test führt den Arbeitsablauf bis zur DNS-Abfrage auf Trixie aus und prüft die Sichtbarkeit freigegebener Inhalte für Lesekonten.

### T2.9 · Typisierte RRsets und Quelltextmodus

**Kontext** 120–175k · **Voraussetzungen** T2.8

Typisierte Eingaben für SOA, NS, A, AAAA, CNAME, MX, TXT, PTR, SRV, CAA, TLSA, DS, SVCB und HTTPS ergänzen. Weitere Typen einschließlich `TYPE####` über geprüfte RR-Syntax bearbeiten. Den geprüften Masterfile-Quelltextmodus für mehrdeutige Positionen an denselben Entwurfs- und Prüfablauf anschließen. Tests prüfen Fehlermeldungen, erhaltene Dateibereiche und die Tastaturbedienung beider Modi.

## M3 · Serverkonfiguration, weitere Zonenkategorien und Transfers

**Abnahme.** Strukturierte Formulare und Quelltexteditor prüfen Änderungen über den M2-Arbeitsablauf. Alle Zonenkategorien der SPEC zeigen ihre passenden Aktionen. In der Testumgebung sind Bezug und Stand einer Secondary-Zone nach einem Transfer sichtbar.

### T3.1 · Geprüfter Quelltexteditor für Konfiguration

**Kontext** 95–150k · **Voraussetzungen** T2.8

Freigegebene Konfigurationsdateien im Include-Graphen gezielt bearbeiten und auch von BIND akzeptierte Direktiven ohne Formular über Vorschau und Kandidatenprüfung anwenden. Maskierte Werte serverseitig erhalten. Tests prüfen, dass unveränderte Dateibereiche bytegenau erhalten bleiben, die Diagnosen zur richtigen Datei gehören und Geheimnisse in Editor, Diff und Journal maskiert sind.

### T3.2 · Strukturierte Server- und View-Einstellungen

**Kontext** 115–170k · **Voraussetzungen** T3.1

Formulare für globale `options`, Views, ACLs, Listener, DNS-Transporte, Rekursion und Forwarder integrieren. Geltungsbereich und Quellposition der Direktive sichtbar machen. Direktiven anhand der Fähigkeiten der installierten Version anbieten. Roundtrip-Tests prüfen gezielte Updates bei unbekannten Anweisungen im selben Block.

### T3.3 · Logging, Statistikkanäle und Zugriffsrichtlinien

**Kontext** 105–160k · **Voraussetzungen** T3.2

Formulare für Logging, Statistikkanäle, Transfer- und Update-Policies sowie TSIG- und TLS-Konfiguration ergänzen. Vertrauliche Werte geschützt verarbeiten und Referenzen auf freigegebene Quellen verwenden. BIND- und HTTP-Tests prüfen gültige Konfiguration, Rückmeldung bei ungültigen Werten sowie die Maskierung in Diagnosen und Journal.

### T3.4 · Secondary-Zonen und Transferaktionen

**Kontext** 100–155k · **Voraussetzungen** T2.8

Secondary-Zonen konfigurieren und Status sowie lesbare Records anzeigen. Der Record-Editor verweist für Änderungen auf den Primary. `notify`, `refresh` und `retransfer` je nach Eignung von Zone und BIND-Version anbieten. Eine isolierte Primary-/Secondary-Konstellation prüft gezielten Transfer, Serial und Ergebnisanzeige für die richtige View.

### T3.5 · Weitere klassische Zonentypen und `in-view`

**Kontext** 110–170k · **Voraussetzungen** T2.8

Passende Konfigurations- und Betriebsaktionen für Forward, Stub, Static Stub, Hint, Redirect und Mirror ergänzen. `in-view` auf die datenliefernde Zone auflösen und im Editor verlinken. Fixtures und BIND-Tests prüfen unterstützte Aktionen, Referenzen über Views und Berechtigungen auf Ziel und Quelle.

### T3.6 · Catalog Zones und Response Policy Zones

**Kontext** 125–180k · **Voraussetzungen** T3.2, T3.4

Kataloge, ihre Mitgliedszonen und deren Herkunft darstellen und passende Katalogaktionen anbinden. Response-Policy-Konfiguration und Bearbeitung der zugehörigen Zonendaten in Vorschau und Anwenden aufnehmen. Integrationstests zeigen eine aus dem Katalog übernommene Zone und die erwartete DNS-Antwort nach einer RPZ-Änderung.

## M4 · Dynamische Zonen, DNSSEC und Betriebsaktionen

**Abnahme.** Dynamische RRset-Änderungen werden am Dienst bestätigt. Status, DS-Export und unterstützte Schlüsseloperationen stehen bereit. Diagnose, Caches, Protokolle, Statistiken und Dienststeuerung sind je nach installierter Funktion und Rolle verfügbar.

### T4.1 · Dynamische Primary-Zonen über DNS UPDATE

**Kontext** 115–170k · **Voraussetzungen** T2.9, T3.3

Entwürfe für dynamische Primaries unter derselben Instanzsperre mit autorisiertem TSIG und RRset-Vorbedingungen anwenden. BIND führt Journal und Serial. Das Ergebnis am DNS-Dienst in der richtigen View prüfen. Tests mit einer dynamischen Zone decken erfolgreiche Änderungen, konkurrierende Updates, abgewiesene Vorbedingungen und ein unklar gebliebenes Ergebnis nach einem Timeout ab.

### T4.2 · Inline-Signing und freigegebene Quellzonen

**Kontext** 80–130k · **Voraussetzungen** T4.1

Die freigegebene unsignierte Quelle bei Inline-Signing erkennen und den passenden statischen oder dynamischen Schreibweg verwenden. Die Oberfläche zeigt Quelle und beobachteten Signaturzustand. Integrationstests bestätigen bei statischen und dynamischen Zonen, dass BIND die Signaturen aus den angewandten Änderungen erzeugt.

### T4.3 · DNSSEC-Policies, Trust Anchors, Status und DS-Export

**Kontext** 100–155k · **Voraussetzungen** T3.3, T4.2

DNSSEC-Policies und Trust Anchors als validierte Konfigurationsänderungen anbieten. Schlüssel- und Signaturstatus aus BIND auslesen und DS-Daten exportieren. BIND verwaltet die privaten Schlüssel. Fixtures prüfen Status, Export und Fehlermeldungen für unterstützte Optionen der Testversionen.

### T4.4 · Unterstützte DNSSEC-Schlüsseloperationen

**Kontext** 65–110k · **Voraussetzungen** T4.3

Die von der installierten BIND-Version unterstützten Schlüsseloperationen mit Rechteprüfung und einer Bestätigung anbieten, die Zone, View und Auswirkung nennt. Das Ergebnis im Journal erfassen und den beobachteten Status nach der Aktion aktualisieren. Integrationstests decken eine verfügbare Operation sowie ihre Behandlung bei fehlenden Voraussetzungen ab.

### T4.5 · Konfigurationsprüfung, Cache und DNS-Diagnose

**Kontext** 90–140k · **Voraussetzungen** T2.8

Konfigurationsprüfung, Reconfigure und gezielten Reload als eigenständige Betriebsaktionen an die vorhandene Prüflogik anschließen. Versionsabhängige Cache-Operationen und DNS-Abfragen gegen den konfigurierten Dienst ergänzen. Tests prüfen Argumente, Ziel, Rechte und die Anzeige des Ergebnisses.

### T4.6 · Protokolle und Statistiken

**Kontext** 85–135k · **Voraussetzungen** T3.3

BIND-Protokolle aus freigegebenen Quellen und Statistiken des konfigurierten Kanals anzeigen. Abfragen und Ausgaben begrenzen. Tests prüfen Berechtigungen, fehlende oder unerreichbare Quellen, bereinigte Ausgaben und die Anzeige der letzten Ladefehler in der Übersicht.

### T4.7 · Optionale systemd-Dienststeuerung

**Kontext** 65–110k · **Voraussetzungen** T1.7

Start, Stopp und Neustart ausschließlich für die konfigurierte Unit mit gezielter Delegation anbieten. Verfügbarkeit und beobachteten Zustand anzeigen und Ergebnisse protokollieren. In einer isolierten systemd-Umgebung sind Aktionen mit eingerichteter Delegation erfolgreich. Ohne Delegation zeigt die Anwendung die fehlende Voraussetzung an.

## M5 · Verwaltung, Installation und Freigabe

**Abnahme.** Benutzer, Rollen, Sitzungen und Änderungsverlauf sind über die Verwaltung nutzbar. Die dokumentierte Trixie-Installation besteht ihre Setup-Prüfungen. Die Freigabematrix deckt beide BIND-Testversionen, beide Datenbank-Backends und Chromium ab.

### T5.1 · Benutzer- und Sitzungsverwaltung

**Kontext** 75–125k · **Voraussetzungen** T1.5

Administratoren können Benutzer einladen oder direkt anlegen, Rollen vergeben und Sitzungen widerrufen. Formulare, Rückmeldungen und Fehler sind auf Deutsch und Englisch verfügbar. Tests prüfen den Zugriff auf Verwaltungsaktionen, die Wirksamkeit von Rollenänderungen und den Widerruf auf beiden Backends.

### T5.2 · App-Schema und dauerhafter Verlauf

**Kontext** 90–145k · **Voraussetzungen** T1.5

Die vorhandenen Aktionsereignisse für den dauerhaften Verlauf im gewählten SQL-Backend speichern. `sqlc` und Goose versionieren. Die SQL-Migrationen je Dialekt dienen `sqlc` als Schemaquelle. PostgreSQL nutzt `pgxpool` und `sql_package: "pgx/v5"`, Goose verwendet `pgx/v5/stdlib`. SQLite nutzt `modernc.org/sqlite`. Goose erfasst die App-Schemaversion separat von den Migrationen von `deicod/auth`. Integrationstests prüfen je Dialekt eine leere Datenbank und ein Upgrade mit vorhandenen Daten.

### T5.3 · Durchsuchbarer Änderungsverlauf

**Kontext** 55–95k · **Voraussetzungen** T5.1, T5.2

Den Verlauf mit Akteur, Zeitpunkt, Ziel, Aktion und Ergebnis durchsuchen und filtern. Rollen und Objektfreigaben auch auf historische Einträge anwenden. Tests prüfen erfolgreiche und fehlgeschlagene Aktionen, Suchergebnisse und Maskierung von Geheimnissen.

### T5.4 · Debian-Installation und Betreiberanleitung

**Kontext** 80–130k · **Voraussetzungen** T4.7, T5.2

Dienstkonto, systemd-Einrichtung, Debian-AppArmor-Profil, Datei- und Sicherungsrechte, Proxy und CLI-Ersteinrichtung dokumentieren. Eine isolierte Installation prüft die Standardpfade, Pfad-Overrides und fehlende Voraussetzungen unter der vorgesehenen Zugriffssicht für Webdienst und BIND. Die Anleitung beschreibt auch die Wiederherstellung nach einem nicht automatisch behebbaren Fehler.

### T5.5 · Freigabematrix und vollständige Abnahme

**Kontext** 105–165k · **Voraussetzungen** T3.5, T3.6, T4.4, T4.5, T4.6, T5.3, T5.4

`make test`, `make test-e2e`, Chromium-Navigation und die BIND-Integration auf isoliertem Debian 13 ausführen. Das gepflegte Trixie-Paket der 9.20-Reihe und BIND 9.20.32 als ISC-Referenz der SPEC abdecken. Spätere stabile Reihen anhand der verfügbaren Direktiven und Befehle jeweils vor Freigabe testen. Die Abnahme erfasst je schreibendem Pfad Rechte, Validierung, unveränderte Dateibereiche, Fehlerverhalten und Verifikation am Dienst. Beide SQL-Backends einschließlich Migrationen und Anmeldung prüfen und die getesteten Versionen und Ergebnisse festhalten.

## Projektchecks pro Task

Go-Code und templ-Quellen folgen der Projektstruktur. Oberflächen nutzen servergerendertes HTML, lokale Komponenten und semantische Tokens. Datastar-Teilantworten laufen über den vorhandenen Adapter. Seiten laden benötigte Erweiterungen lokal unter der Nonce-CSP. Bei `.templ`-Änderungen die Go-Dateien mit `make generate` aktualisieren. Für Quelländerungen vor dem Commit `make fmt` und `make test` ausführen. Bei geänderten Utility-Klassen `make css` mit der gepinnten Tailwind-CLI ausführen. Nach Änderungen am Komponenten-JavaScript die Browser-Assets mit `go tool shadcn-templ bundle` aktualisieren. Änderungen an Start, Routen oder eingebetteten Assets mit `make test-e2e` prüfen. Für interaktives Verhalten Chromium und für BIND-Funktionen die isolierte Integrationsumgebung verwenden.
