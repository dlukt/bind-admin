# Freigabematrix und Abnahmebericht

Abnahme am 27. Dezember 2026 für T5.5 auf dem integrierten Stand
`b7785b80b869481a04fa34dbbc52f1c1e6716170` mit der in diesem Bericht
beschriebenen DNSSEC-Korrekturen. Alle BIND-Instanzen und PostgreSQL liefen
isoliert. Die Prüfung der Debian-Installation lief in einer eigenen QEMU-VM.
[Umsetzungsplan](../PLAN.md#t55--freigabematrix-und-vollständige-abnahme) ·
[Abnahmestufen der SPEC](SPEC.md#umsetzung-und-abnahme)

| Prüfung | Getestete Umgebung | Ergebnis |
| --- | --- | --- |
| `make test`, `make test-e2e` | Go 1.27.5 unter Linux/amd64, SQLite 3.54.1 über `modernc.org/sqlite` v1.64.0 | Bestanden mit leeren Datenbanken, vorhandenen Konten, Anmeldung und Verwaltung |
| `make test`, `make test-e2e` mit `BIND_ADMIN_TEST_POSTGRES_DSN` | PostgreSQL 19.0 aus `postgres:19.0-alpine3.24`, eigene Testschemata pro Lauf | Bestanden. Die Konten-, Journal- und Binärtests haben ihre PostgreSQL-Fälle ausgeführt |
| Chromium-Tests aus `make test` | Chromium 159.0.8154.112 auf Arch Linux | Bestanden. Sidebar, Drawer, Tastatur und Fokus, Sprachwahl, Farbschema und Datastar-Navigation unter Nonce-CSP |
| BIND-Integration, Variante `trixie` | Debian 13.8, BIND `1:9.20.30-1~deb13u1`, Chromium 156.0.8078.159 | `test-bind`, `test-bind-browser`, `test-bind-secondary`, `test-bind-classic`, `test-bind-dnssec` bestanden |
| BIND-Integration, Variante `isc` | Debian 13.8, BIND 9.20.32 (`1d7ea6e`) aus dem ISC-Quellarchiv, Chromium 156.0.8078.159 | Dieselben fünf Ziele bestanden |
| `make test-systemd` | Debian 13.8 mit systemd `257.13-1~deb13u1`, sudo `1.9.16p2-3+deb13u9` und cgroup v2 | Fehlende, teilweise und vollständige Delegation geprüft. Start, Neustart und Stopp zeigten den erwarteten Live-Zustand |
| `sudo ./tests/debian/smoke.sh --disposable-vm` | Debian 13 Trixie, Cloud-Kernel 6.12.122, BIND `1:9.20.30-1~deb13u1`, systemd `257.13-1~deb13u1`, AppArmor `4.1.0-1`, nginx `1.26.3-3+deb13u12`, SQLite | Bestanden. Defaults, Pfad-Overrides, fehlende Voraussetzungen, HTTPS-Anmeldung und Antworten von `named.service` mit erzwungenem AppArmor-Profil geprüft |

Die Fälle `TestSQLiteAccounts` und `TestPostgresAccounts` prüften
Kontenmigration, konkurrierende Ersteinrichtung, Passwortprüfung und
Sitzungswiderruf. `TestJournalOnEmptyDatabase` prüfte Goose-Version 1 und
erhaltene Ereignisse beim Wiederöffnen. In `TestProductionBinary` startete
der Dienst auf einer bereits mit dem CLI-Konto befüllten Datenbank, ergänzte
das App-Schema und prüfte Anmeldung, Rollenwechsel, Sitzungen und Verlauf
über HTTPS. [Kontentests](../internal/accounts/accounts_test.go) ·
[Binär- und HTTPS-Test](../tests/e2e/smoke_test.go) ·
[Migrations- und Verlaufstest](../tests/e2e/journal_test.go)

Nach der Anmeldung zeigten die Browserläufe mit BIND die Konfiguration, das
Zoneninventar und Betriebsinformationen. `test-bind` verglich die Includes,
Views und Zonen mit `named-checkconf` und prüfte `rndc status`,
`zonestatus` und unterschiedliche DNS-Antworten derselben Zone je View.
Die datenbankbezogenen Läufe prüften beide Backends. Die BIND-Browserläufe
und die Installation verwendeten SQLite. [BIND-Smoke](../internal/bind/integration_test.go)

## Schreibpfade und Betriebsaktionen

| Pfad | Geprüfte Rechte und Fehlerfälle | Beobachtetes Ergebnis |
| --- | --- | --- |
| Statische Primaries anlegen, importieren, bearbeiten und entfernen. Typisierte RRsets und Masterfile-Quelltext | Zonenfreigaben, Sitzungsbindung, freigegebene Pfade, ungültige RRsets und BIND-Kandidaten, abweichende Revisionen, Reload-Fehler und unterbrochene Aktivierung | Unveränderte Includes, Kommentare und Direktiven bytegenau erhalten. Gesicherte Masterfiles und Wiederherstellung geprüft. Chromium zeigte Diff und Diagnosen, DNS bestätigte Daten und SOA-Serial in der betroffenen View. [Integrationsfälle](../internal/bind/integration_test.go) · [Browserablauf](../internal/http/zone_workflow_browser_test.go) |
| Konfigurationsquelltext, Options- und View-Formulare, ACLs, Logging, Statistik, Transfer- und Update-Policies sowie TSIG/TLS | Administrator und CSRF, Pfadfreigaben, positionsgenaue BIND-Diagnosen, abgelehnte Direktiven und maskierte Geheimnisse | Kommentare und freigegebene Abschnitte blieben bytegenau erhalten. TSIG-Quelldatei und deren Rechte blieben erhalten. BIND prüfte die Kandidaten, aktivierte geprüfte Änderungen per Reconfigure und lieferte DNS- und Statistikantworten. [Quelltext](../internal/bind/config_source_integration_test.go) · [Strukturierte Einstellungen](../internal/bind/config_settings_integration_test.go) · [Diensteinstellungen](../internal/bind/config_service_settings_integration_test.go) |
| Secondary, klassische Zonentypen und `in-view` | Rollen, CSRF, Ziel- und Quellfreigaben, unzulässige Ziele und versionsabhängige Transferaktionen | Chromium prüfte Refresh und Retransfer, geladene und gespeicherte Serials je View, Forwarding und gemeinsame Zonendaten. Die Transferdateien stammen von BIND, und der Editor verweist bei `in-view` auf die Quelle. [Secondary](../internal/http/zone_transfers_browser_test.go) · [Klassische Typen](../internal/http/zone_classic_browser_test.go) |
| Catalog Zones und RPZ | Objektfreigaben, ungeeignete Aktionen und eine von BIND abgelehnte RPZ-Referenz | BIND lud den Katalog und übernahm eine Mitgliedszone. Gezielter Refresh, bytegenauer RPZ-Konfigurationsedit, neuer RPZ-Datenstand per RNDC und erwartete Antworten am Consumer belegt. Der Primary lieferte seine bisherigen Daten weiter. [HTTP-Schutz](../internal/http/zone_catalog_test.go) · [Integration](../internal/bind/catalog_rpz_integration_test.go) |
| Dynamische Primaries und Inline-Signing | Administrator, CSRF und autorisiertes TSIG je View, Konflikte, abgewiesene Vorbedingungen und unbestätigter Timeout | DNS UPDATE bestätigte die Änderungen am Dienst. Beim Update blieben das Masterfile unverändert und die Journalführung bei BIND. Beim statischen Inline-Signing blieben Includes erhalten, und BIND veröffentlichte die neuen A- und RRSIG-Records aus der editierten unsignierten Quelle. [Dynamische Updates](../internal/bind/dynamic_update_integration_test.go) · [Inline-Signing](../internal/bind/inline_signing_integration_test.go) |
| DNSSEC-Policies, Trust Anchors und Schlüsseloperationen | Schreibrechte, ungültige Policy und Anker, View und Schlüssel, Administrator, CSRF, fehlende Policy und manueller Modus | Gezielte Konfigurationsedits, geladene Trust Anchors, Signaturstatus und geprüfter DS-Export. Chromium prüfte Veröffentlichung, Rollover, `loadkeys` und manuellen Schritt. Die reale Rücknahme ist unten belegt. Die Schlüsseloperationen ließen die App-verwalteten Dateien bytegenau erhalten. [DNSSEC-Konfiguration](../internal/bind/dnssec_integration_test.go) · [Chromium](../internal/http/zone_dnssec_browser_test.go) |
| Konfigurationsprüfung, Reconfigure, Reload, Cache und Diagnose, Protokolle und Statistik | Rollen und CSRF, abgelehnte Kandidaten, falsche View, eingeschränkter Kontrollkanal, fehlende oder unerreichbare Quellen | Live-Serial und DNS-Antwort nach gezieltem Reload sowie bisherige Antwort in der anderen View bestätigt. RNDC akzeptierte die Cache-Befehle. Chromium aktualisierte Protokolle und Statistiken bei gleichbleibendem Nonce. [RNDC-Integration](../internal/bind/operations_integration_test.go) · [Browserablauf](../internal/http/operational_observations_browser_test.go) |
| Konten, Sitzungen, Verlauf und systemd-Steuerung | Schutz der Administratoraktionen, ungültige Eingaben, Rollenwechsel, Sichtbarkeit des Verlaufs, CSRF, falsche Unit und fehlende Delegation | Konten und Verlauf blieben im gewählten Backend erhalten. Aktive Sitzungen übernahmen geänderte Rechte und ließen sich widerrufen. systemd meldete den neuen Zustand der festgelegten Unit. [Verwaltung](../tests/e2e/administration_test.go) · [Verlauf](../internal/http/journal_test.go) · [Dienststeuerung](../internal/http/systemd_integration_test.go) |

## Beobachteter DS-Rollover

Der neue Integrationstest startet einen autoritativen Parent und ein
Inline-signiertes Child in einer benannten View. Er exportiert die DS-Records
aus dem Child und prüft beim Parent die tatsächliche SOA-Serial und den
autoritativen DS-RRset. In der Testzone folgt auf den bisherigen DS der Satz
mit beiden DS-Records und anschließend der Ersatz-DS allein. Die Anwendung
bestätigt die jeweilige Veröffentlichung und stößt den KSK-Rollover über RNDC
an. [Parent-/Child-Test](../internal/bind/dnssec_rollover_integration_test.go)

Auf beiden BIND-Versionen erreichte der neue DS vor der Bestätigung den
Zustand `rumoured`. Beim auslaufenden Schlüssel meldete BIND das Ziel
`hidden` und den DS-Zustand `unretentive`, bevor die Rücknahme bestätigt war.
Die bisherige Schlüsselauswahl lehnte in diesen Zuständen die jeweilige
Bestätigung ab. Die korrigierte Auswahl erlaubt `rndc dnssec -checkds …
published` beziehungsweise `withdrawn`, nachdem der Betreiber die
autoritative Parent-Antwort geprüft hat. Die HTTP-Prüfung deckt auch die
Ablehnung einer verfrühten Rücknahmebestätigung und einen unbestätigten
RNDC-Ausgang ab. [RNDC-Handbuch](https://bind9.readthedocs.io/en/v9.20.32/manpages.html#cmdoption-rndc-dnssec-checkds) ·
[HTTP-Test](../internal/http/zone_dnssec_test.go)

Nach der beobachteten Entfernung des alten DS beim Parent quittierte BIND die
Rücknahme. Der Child-Server meldete zunächst weiterhin `unretentive` und nach etwa
sechs Sekunden `hidden`. Der DNSKEY-basierte DS-Export enthielt anschließend
nur den Ersatzschlüssel. Die Child-Zone beantwortete weiterhin die signierte
A-Abfrage. Hauptkonfiguration und unsignierte Child-Quelle blieben bytegenau
erhalten. Die Fixture verwendete fünf Sekunden DS-TTL und eine Sekunde
Parent-Propagation. Die Messung gilt für diese Testpolicy. Öffentliche
Registrar-Workflows, Resolver-Caches und die spätere Löschung alter
Schlüsseldateien liegen außerhalb dieses Aufbaus.
[BIND-Referenz zu den Policy-Timern](https://bind9.readthedocs.io/en/v9.20.32/reference.html#namedconf-statement-parent-ds-ttl)

## Wiederholung und Freigabe weiterer Versionen

```sh
env -u BIND_ADMIN_TEST_POSTGRES_DSN GOFLAGS='-count=1 -v' make test test-e2e
BIND_ADMIN_TEST_POSTGRES_DSN='postgres://localhost/bind_admin_test' \
    GOFLAGS='-count=1 -v' make test test-e2e

for variant in trixie isc; do
    for target in test-bind test-bind-browser test-bind-secondary test-bind-classic test-bind-dnssec; do
        make "$target" BIND_TEST_VARIANT="$variant" || exit 1
    done
done
make test-systemd
```

Der DS-Rollover läuft in beiden Varianten von `make test-bind` mit.
Die Chromium-Ziele wurden pro Version nacheinander ausgeführt.
Für die Installationsprüfung das gebaute Programm und die Testdateien in
eine frische Gast-VM übernehmen und den dokumentierten Smoke ausführen.
[PostgreSQL-Testdatenbank](../README.md#local-accounts) ·
[Debian-Installationsprüfung](debian-installation.md#isolierte-installationsprüfung)

Für die Freigabe weiterer stabiler BIND-Reihen zuerst deren tatsächliche
Version, verfügbare Direktiven und RNDC-Befehle ermitteln. Die passenden
Fälle der Matrix einschließlich negativer Voraussetzungen, Beobachtung am
Dienst und Wiederherstellung mit der installierten Reihe ausführen. Die
Ergebnisse pro Version festhalten. Dieser Bericht erfasst die beiden
oben aufgeführten BIND-Builds. [Versionsvorgaben](SPEC.md#kompatibilität-und-installation)
