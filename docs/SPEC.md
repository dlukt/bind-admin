# BIND Admin

Produktspezifikation · 26. Dezember 2026

BIND Admin verwaltet eine bestehende BIND-9-Instanz über eine Weboberfläche. Administratoren können die Serverkonfiguration, Zonen und Resource Records einsehen, Änderungen prüfen und anwenden sowie den Betrieb überwachen. Die erste Installation umfasst eine lokale `named`-Instanz, einen Go-Dienst und die vorhandenen BIND-Werkzeuge.

## Kompatibilität und Installation

- Referenz ist **BIND 9.20.32**, die aktuelle stabile ISC-Version der Reihe 9.20 ESV am Stichtag. Die Unterstützung beginnt bei der stabilen 9.20-Reihe. Spätere stabile BIND-9-Reihen werden anhand der installierten Version und ihrer verfügbaren Direktiven und Befehle unterstützt und vor Freigabe mit Integrationstests geprüft. [ISC BIND 9](https://www.isc.org/bind/) · [BIND Administrator Reference Manual](https://bind9.readthedocs.io/en/stable/)
- **Debian 13 Trixie** ist die erste Zielplattform. Die Testmatrix umfasst das gepflegte Trixie-Paket aus der 9.20-Reihe und die aktuelle stabile ISC-Version. `bind9`, `bind9-utils`, systemd und das Debian-AppArmor-Profil bilden die Referenzumgebung. [Debian-Paket bind9](https://packages.debian.org/trixie/bind9) · [Debian-Paket bind9-utils](https://packages.debian.org/trixie/bind9-utils)
- Beim Setup prüft BIND Admin Version, erreichbaren Kontrollkanal, ausführbare Werkzeuge und Lese- und Schreibrechte der freigegebenen Pfade. Einzelne Funktionen zeigen an, wenn Voraussetzungen fehlen. Pfad-Overrides genügen für Installationen mit abweichender Verzeichnisstruktur. Weitere Distributionen können dieselbe Schnittstelle verwenden.

| Einstellung | Debian-Vorgabe |
| --- | --- |
| Hauptkonfiguration | `/etc/bind/named.conf` |
| BIND-Arbeitsverzeichnis | Aus `options { directory … }`, standardmäßig `/var/cache/bind` |
| Verzeichnis für neu verwaltete Zonen | `/var/lib/bind/bind-admin` |
| Programmpfade | `/usr/sbin/named`, `/usr/bin/named-checkconf`, `/usr/bin/named-checkzone`, `/usr/sbin/rndc` |
| systemd-Unit und Kontrollkanal | `named.service`, lokales `rndc` |
| App-Zustand und Sicherungen | `/var/lib/bind-admin` |

Der Betreiber setzt Pfade, `rndc`-Verbindung, HTTP-Listen-Adresse und öffentliche Origin in der Dienstkonfiguration. Dazu gehören die erlaubten Lese- und Schreibwurzeln für Konfigurations- und Zonendateien. Die BIND-Installation muss die dafür nötigen Dateirechte und AppArmor-Freigaben erhalten. [Debian-Dateiliste](https://packages.debian.org/trixie/amd64/bind9/filelist) · [README.Debian zu BIND](https://sources.debian.org/src/bind9/1%3A9.20.4-4/debian/README.Debian/)

## Funktionsumfang

| Bereich | Ziel |
| --- | --- |
| Übersicht | BIND-Version, Status, letzte Ladefehler, Zonen nach View und Typ, SOA-Serials und Zustand von Transfers und DNSSEC. |
| Konfiguration | Includes mit Quelldatei und Position, globale `options`, Views, ACLs, Listener und DNS-Transporte, Rekursion und Forwarder, Logging, Statistikkanäle, Transfer- und Update-Policies, TSIG und TLS. Häufige Direktiven erhalten Formulare. Für weitere von BIND akzeptierte Direktiven steht ein validierter Quelltexteditor für freigegebene Dateien bereit. |
| Zonen | Suche, Filter, Anlegen, Import, Bearbeiten, Export und Entfernen für Vorwärts- und Reverse-Zonen. Im Ausbau folgen Secondary, Forward, Stub, Static Stub, Hint, Redirect, Mirror, `in-view`, Catalog Zones und Response Policy Zones jeweils mit den passenden Aktionen. |
| Resource Records | Tabelle und Editor pro RRset mit Typ, Owner, TTL und RDATA, Suche, Mehrfachänderungen in einem Entwurf und Vorschau. Typisierte Eingaben für SOA, NS, A, AAAA, CNAME, MX, TXT, PTR, SRV, CAA, TLSA, DS, SVCB und HTTPS. Weitere Typen sind per geprüfter RR-Syntax einschließlich `TYPE####` editierbar. |
| DNSSEC | DNSSEC-Policies und Trust Anchors verwalten, Signatur- und Schlüsselstatus ansehen, DS-Daten exportieren und unterstützte Schlüsseloperationen über BIND anstoßen. Private Schlüssel verwaltet BIND. |
| Betrieb | Konfigurationsprüfung, `rndc status` und `zonestatus`, Reconfigure und gezielter Reload, Notify, Refresh und Retransfer, Cache-Operationen sowie DNS-Abfragen gegen den konfigurierten Dienst. Protokolle und Statistiken aus freigegebenen Quellen, Start, Stopp und Neustart bei eingerichteter systemd-Delegation. |
| Konten und Verlauf | Administratoren verwalten lokale Benutzer und Sitzungen. Lesekonten sehen Status und freigegebene Inhalte. Der Änderungsverlauf zeigt Akteur, Zeitpunkt, Ziel, Aktion und Ergebnis. |

Für versionsabhängige Direktiven und Betriebsaktionen gilt das Handbuch der installierten BIND-Reihe. [BIND-Konfigurationsreferenz](https://bind9.readthedocs.io/en/stable/reference.html) · [BIND-Werkzeuge und `rndc`](https://bind9.readthedocs.io/en/stable/manpages.html) · [RFC 3597](https://www.rfc-editor.org/rfc/rfc3597)

### Konfiguration und Zonendaten

- `named.conf`, seine Includes und die von BIND verwalteten Zonendaten sind die maßgebliche Datenquelle. Includes bleiben an ihrer Position. `github.com/dlukt/namedconf` liefert den konkreten Syntaxbaum für gezielte Änderungen an den betroffenen Stellen. `github.com/dlukt/namedzone` liefert die typisierte Sicht auf BIND-Konfigurationsblöcke, etwa Zonen und Views. Unveränderte Bereiche, Kommentare und unbekannte Direktiven bleiben bytegenau erhalten. Roundtrip-Tests sichern das auch beim Bearbeiten eines bekannten Blocks mit unbekannten Anweisungen. [namedconf](https://github.com/dlukt/namedconf) · [namedzone](https://github.com/dlukt/namedzone)
- Eine Zone wird über **View, Klasse und kanonischen Zonennamen** identifiziert. Die Oberfläche zeigt die dazugehörigen Quelldateien, Zone-Typ, effektive Optionen und Serial. Bei `in-view` verweist der Editor auf die Zone, die die Daten bereitstellt. Bei Secondary-Zonen liegen Änderungen an den Records beim Primary. Die Oberfläche bietet hier Status, lesbare Records und Transferaktionen.
- `github.com/miekg/dns` übernimmt DNS-Namen, RDATA, DNS-Abfragen und die fachliche RR-Verarbeitung. Der Dateieditor erhält `$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`, Kommentare und unveränderte Textbereiche. Der geprüfte Quelltextmodus deckt mehrdeutige Record-Positionen in komplexen Quelldateien ab. Beim RRset prüft die Anwendung unter anderem einheitliche TTL, CNAME-Regeln, Apex-SOA und -NS und die Zugehörigkeit zur Zone. [Go-Paket miekg/dns](https://pkg.go.dev/github.com/miekg/dns)
- Statische Primary-Zonen erhalten eine SOA-Serial nach RFC 1982, die gegenüber den relevanten Datei- und Live-Ständen fortschreitet. Dynamische Primary-Zonen werden per DNS UPDATE mit autorisiertem TSIG und RRset-Vorbedingungen bearbeitet. BIND verwaltet dabei Journal und Serial. Bei Inline-Signing bearbeitet die Anwendung die freigegebene unsignierte Quelle. [RFC 1982](https://www.rfc-editor.org/rfc/rfc1982) · [RFC 2136](https://www.rfc-editor.org/rfc/rfc2136) · [BIND-Manpages](https://bind9.readthedocs.io/en/stable/manpages.html)

### Änderungen anwenden

1. Der Entwurf erfasst die Revision der betroffenen Dateien und, wo relevant, die aktive SOA-Serial. Die Oberfläche zeigt einen Diff, die betroffenen Views und Zonen sowie die geplante Betriebsaktion. Geheimnisse erscheinen maskiert.
2. Der Dienst erzeugt einen temporären Kandidaten. Die Prüfung bildet BINDs Arbeitsverzeichnis, Include-Pfade und Zugriffssicht nach. Er verwendet `named-checkconf` für die Gesamtkonfiguration, `named-checkconf -z` zum Testladen der Primary-Zonen und `named-checkzone` für betroffene Masterfiles. Fehler bleiben mit Datei und Zeile am Entwurf sichtbar.
3. Beim Anwenden serialisiert der Dienst Änderungen pro Instanz und prüft die Revisionen unter der Sperre erneut. Externe Änderungen erzeugen einen Konflikt mit einer neuen Vorschau. Dateien werden vorab geschützt gesichert und mit atomarer Ersetzung je Datei, den vorgesehenen Besitzern und Berechtigungen sowie einem auf Platte gesicherten Wiederherstellungsstand geschrieben.
4. `rndc reconfig` lädt Konfigurationsänderungen. Ein gezieltes `rndc reload` übernimmt geänderte statische Zonendaten. Bei Bedarf führt der Dienst beide Aktionen aus. Anschließend prüft er den beobachteten Zustand, etwa die geladene Serial in der richtigen View. Bei dynamischen Zonen kontrolliert er das Ergebnis des DNS UPDATE am Dienst.
5. Bei einem Fehler unterscheidet der Dienst Datei- und Laufzeitstand. Er stellt den vorherigen Stand wieder her und prüft dessen Aktivierung oder zeigt eine nötige manuelle Wiederherstellung an. Für eine bereits veröffentlichte SOA-Serial erzeugt das Zurücksetzen eine neue, höhere Serial nach RFC 1982. Nach einem Prozessabbruch wird ein offener Dateivorgang beim Start erkannt. Das Entfernen einer Zonendeklaration lässt das Masterfile zunächst gesichert verfügbar.

## Oberfläche und Sprachen

- Das Template liefert `net/http`, templ, Datastar, Tailwind und lokal eingebettete shadcn-templ-Komponenten. Einfache Seiten und Formulare funktionieren als servergerendertes HTML. Datastar ergänzt Filter, Vorschauen, Statusaktualisierung und Teilantworten über den vorhandenen Adapter mit Nonce-CSP. [Template](https://github.com/dlukt/templ-datastar-starter)
- Die Standard-Sidebar von shadcn-templ hat die Einträge Übersicht, Konfiguration, Zonen, Betrieb und Verwaltung. Auf kleinen Bildschirmen öffnet sie als Drawer. Die Kopfleiste enthält Sidebar-Schalter, Breadcrumbs und ein Kontomenü für Sprache, Farbschema und Abmeldung. Kontextmenüs und Bestätigungsdialoge benennen Ziel, View und Auswirkung der Aktion. Fokusführung und Statusmeldungen funktionieren mit Tastatur und Screenreader. [Sidebar](https://shadcn-templ.com/docs/components/sidebar) · [Breadcrumb](https://shadcn-templ.com/docs/components/breadcrumb)
- Farbschema **Hell, Dunkel, System**. Benutzerauswahl und Sidebar-Zustand können im Browser gespeichert werden. Die Seiten nutzen die semantischen Farben des Templates.
- `github.com/nicksnyder/go-i18n/v2` lokalisiert UI, Formularfehler und Aktionsmeldungen. Der Startumfang ist Deutsch und Englisch. Eine gewählte Sprache hat Vorrang vor `Accept-Language`, mit Englisch als Fallback. Das Dokument setzt das passende `lang`. BIND-Direktiven, DNS-Typen und bereinigte Originaldiagnosen behalten ihre technische Schreibweise. [go-i18n](https://github.com/nicksnyder/go-i18n)

## Konten, Speicherung und Zugriffsrechte

- `github.com/deicod/auth` übernimmt lokale Konten, Passwortprüfung und Sitzungen mit seinen vorhandenen SQLite- und PostgreSQL-Backends und Migrationen. Der erste Administrator wird per lokalem CLI-Befehl eingerichtet. Administratoren laden weitere Benutzer ein oder legen sie an, vergeben Rollen und widerrufen Sitzungen. [deicod/auth](https://github.com/deicod/auth)
- **SQLite mit `modernc.org/sqlite`** ist der Standard für lokale Konten. **PostgreSQL 19+** verwendet `github.com/jackc/pgx/v5`. Lokale Konten nutzen das vorhandene pgx-Backend von `deicod/auth`. Für eigene PostgreSQL-Abfragen der App stellt `pgxpool` die Verbindungen bereit. Sobald die App eigene persistente Daten benötigt, erzeugt `sqlc` Go-Code für beide Dialekte. Die Go-Generierung für PostgreSQL verwendet `sql_package: "pgx/v5"`. Die Installation wählt ein Backend. Zonendateien und BIND-Konfiguration bleiben auf dem Host. [sqlc für SQLite](https://docs.sqlc.dev/en/stable/tutorials/getting-started-sqlite.html) · [sqlc mit pgx](https://docs.sqlc.dev/en/latest/guides/using-go-and-pgx.html) · [PostgreSQL 19](https://www.postgresql.org/about/news/postgresql-19-released-3449/)
- **Goose (`github.com/pressly/goose/v3`)** führt die versionierten SQL-Migrationen des App-Schemas aus. Die Migrationsdateien je Dialekt dienen `sqlc` als Schemaquelle. Goose verwendet für PostgreSQL `github.com/jackc/pgx/v5/stdlib` und für SQLite `modernc.org/sqlite`. Goose erfasst den Stand der App-Migrationen in seiner Versionstabelle. `deicod/auth` führt die Migrationen für sein eigenes Schema aus. Integrationstests prüfen je Dialekt die Einrichtung einer leeren Datenbank und das Upgrade einer bestehenden Installation. [Goose mit PostgreSQL](https://pressly.github.io/goose/databases/postgres/) · [Goose mit SQLite](https://pressly.github.io/goose/databases/sqlite/) · [Migrationen als Schemaquelle für sqlc](https://docs.sqlc.dev/en/stable/howto/ddl.html)
- Die App prüft Authentifizierung, Rollen und CSRF-Schutz serverseitig bei Formularen, Datastar-Aktionen und betriebsrelevanten Anfragen. Sitzungen nutzen `HttpOnly`- und `SameSite`-Cookies mit `Secure` im HTTPS-Betrieb. Der Dienst bindet standardmäßig an Loopback. Netzwerkzugriff erfolgt über HTTPS und einen explizit konfigurierten Proxy.
- Die Web-App läuft unter einem eigenen Dienstkonto. Dateizugriff bleibt auf freigegebene Verzeichnisse begrenzt, auch bei Includes und Symlinks. `named-checkconf`, `named-checkzone` und `rndc` laufen mit geprüften Argumenten, Laufzeitlimits und begrenzter Ausgabe direkt als Prozesse. Dienststeuerung erhält bei Bedarf gezielt Rechte für die konfigurierte Unit. RNDC-, TSIG- und TLS-Geheimnisse, private DNSSEC-Schlüssel und Datenbankzugänge bleiben außerhalb von Browserzustand, App-Logs und redigierten Diffs.
- Der Dienst protokolliert Änderungen und fehlgeschlagene Aktionen strukturiert über das Journal. Wiederherstellungskopien liegen in einem zugriffsgeschützten Verzeichnis. Ein durchsuchbarer, dauerhaft gespeicherter App-Verlauf verwendet bei Bedarf das gewählte SQL-Backend.

## Umsetzung und Abnahme

1. **Einlesen und Betriebssicht.** Konfiguration mit Include-Graph, Views und Zonen anzeigen, `rndc`-Status abrufen und die Sidebar mit Sprach- und Themeanpassung bereitstellen. Integrationstests prüfen die lokale Anmeldung über SQLite und über pgx mit PostgreSQL 19.
2. **Erster Arbeitsablauf.** Auf Trixie eine statische Primary-Zone anlegen oder importieren, einen RRset bearbeiten, den Diff und die Prüfdiagnosen ansehen, anwenden und die neue SOA-Serial und Antwort per DNS verifizieren. Fehlerhafte Eingaben, externe Dateiänderungen, fehlgeschlagene Reloads und Wiederherstellung werden mit echten BIND-Werkzeugen getestet.
3. **Vollständiger Betrieb.** Strukturierte Serverkonfiguration, die weiteren Zone-Typen, Transfers, dynamische Updates, DNSSEC, RPZ, Catalog Zones, erweiterte Betriebsaktionen und Änderungsverlauf ergänzen. Für jeden schreibenden Pfad werden Rechte, Validierung, unveränderte Dateibereiche und Fehlerverhalten geprüft.

Die bestehende Projektstruktur mit `cmd/server`, `internal/http`, `internal/views` und lokalen Assets bildet die Basis. BIND-Dateizugriffe und Prozessaufrufe gehören in ein eigenes Go-Paket. `goi18n`, `sqlc` und `goose` werden bei ihrer Einführung zusammen mit den vorhandenen Entwicklertools versioniert. Die Freigabe prüft `make test`, `make test-e2e`, die Chromium-Navigation und die BIND-Integration in einer isolierten Trixie-Umgebung.
