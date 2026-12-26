# Installation und Betrieb auf Debian 13

Diese Anleitung setzt Debian 13 Trixie mit systemd und einer lokalen BIND-Instanz
voraus. BIND Admin verwendet ein eigenes Dienstkonto, SQLite und einen
Loopback-Listener. Die Oberfläche zeigt Konfiguration, Zonen und Betriebsstatus.
Sie speichert den Änderungsverlauf in der App-Datenbank und kann mit optionaler
Delegation den BIND-Dienst starten, stoppen und neu starten. Betrieb und
Wiederherstellung von BIND-Dateien erfolgen derzeit über die Host-Werkzeuge.

## Pakete und Dienstkonto

Baue mit `make build` eine Linux-Binärdatei für die Architektur des
Zielhosts. Kopiere `bin/server` und
[deploy/debian](../deploy/debian) auf den Zielhost. Die folgenden Befehle
gehen von diesem relativen Verzeichnisaufbau aus.

```sh
sudo apt update
sudo apt install bind9 bind9-utils bind9-dnsutils apparmor acl
sudo adduser --system --group --no-create-home --home /nonexistent bind-admin
sudo install -o root -g root -m 0755 bin/server /usr/local/bin/bind-admin
sudo install -d -o root -g root -m 0750 /etc/bind-admin
sudo install -o root -g root -m 0600 deploy/debian/bind-admin.env /etc/bind-admin/bind-admin.env
sudo install -o root -g root -m 0644 deploy/debian/bind-admin.service /etc/systemd/system/bind-admin.service
sudo systemd-analyze verify /etc/systemd/system/bind-admin.service
sudo systemctl daemon-reload
```

Bei einem Upgrade bleiben Konto, App-Daten und die angepasste Dienstumgebung
erhalten. Sichere sie vor dem Austausch der Binärdatei. Prüfe neue Unit-Dateien
gegen vorhandene Drop-ins und starte BIND Admin nach dem Update neu.

Die mitgelieferte Unit läuft als `bind-admin` und legt
`/var/lib/bind-admin` mit Modus `0700` an. Systemd bindet
den Rest des Dateisystems für den Dienst weitgehend schreibgeschützt ein.
Freigegeben sind das private App-Verzeichnis, das Verzeichnis für verwaltete
Zonen und private temporäre Verzeichnisse. Einstellungen unter
`/etc/bind-admin` bleiben unter Betreiberkontrolle.
[systemd.exec(5) für Debian Trixie](https://manpages.debian.org/trixie/systemd/systemd.exec.5.en.html)

## BIND-Dateien und AppArmor

BIND verwendet in Debian `named.service` und nach dem Start das
Konto `bind`. Prüfe zuerst `systemctl status named.service`
und `sudo rndc status`. Das Debian-Profil
`/etc/apparmor.d/usr.sbin.named` erlaubt `named`
Lesezugriff auf `/etc/bind` und die vorgesehenen Zugriffe auf
`/var/cache/bind`, `/var/lib/bind` und die Root-Hints.
Der laufende Prozess sollte das Label `named (enforce)` haben.

```sh
sudo aa-status
sudo cat "/proc/$(systemctl show -p MainPID --value named.service)/attr/current"
```

Ist das Profil noch nicht geladen, lade es mit
`sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.named`. Ist der
laufende Prozess unconfined, plane einen Neustart von `named` und
prüfe sein Label erneut.
[Debian-Dateiliste des Pakets bind9](https://packages.debian.org/trixie/amd64/bind9/filelist)

Für eine Debian-Standardinstallation mit dem lokalen RNDC-Schlüssel und einem
eigenen Verzeichnis für statische Masterfiles genügen diese Einstellungen.

```sh
sudo setfacl -m u:bind-admin:r-- /etc/bind/rndc.key
sudo install -d -o bind-admin -g bind -m 2750 /var/lib/bind/bind-admin
sudo install -d -o root -g root -m 0700 /var/backups/bind-admin
```

| Objekt | Zugriff |
| --- | --- |
| BIND-Konfiguration | Betreibereigentum. Gewähre `bind-admin` per ACL Leserechte an den benötigten Dateien und Suchrechte an den Elternverzeichnissen, falls die vorhandenen Rechte fehlen. Halte den Schreibzugriff auf die Konfiguration beim Betreiber. |
| Statische Masterfiles im verwalteten Verzeichnis | `bind-admin:bind` mit Modus `0640`. Modus `2750` am Verzeichnis gibt `bind` Lese- und Suchzugriff. Erstellte Dateien erben die Gruppe. Installiere fertige Dateien mit dem vorgesehenen Modus, da die Web-Unit mit Umask `0077` startet. |
| Laufzeitdaten von `named` | Der Benutzer `bind` braucht die zu seiner Konfiguration passenden Rechte für Cache, Journale, Secondary-Dateien und Schlüssel. Halte diese Daten außerhalb des Schreibbereichs von BIND Admin. |
| RNDC-Anmeldedaten | Der Schlüssel gewährt Zugriff auf den konfigurierten BIND-Kontrollkanal. Gewähre `bind-admin` gezielt Lesezugriff auf die Anmeldedaten und halte den Kanal auf Loopback. Prüfe die ACL nach einem Schlüsseltausch erneut. |
| App-Daten und Sicherungskopien | `accounts.sqlite3` gehört im Modus `0600` dem Dienstkonto. Betreiberkopien bleiben unter `/var/backups/bind-admin` im Modus `0700` unter root-Kontrolle und außerhalb von `BIND_READ_ROOTS` und `BIND_WRITE_ROOTS`. |

Die Root-Listen in der Dienstumgebung begrenzen die BIND-Dateizugriffe der App
zusätzlich zu Dateirechten und systemd. Verwende möglichst kleine Wurzeln und
prüfe Symlink-Ziele sowie alle benötigten Includes. Für die App müssen sowohl
Konfiguration als auch effektives BIND-Arbeitsverzeichnis in den Lesewurzeln
liegen. Der vollständige Variablensatz steht im [README](../README.md#bind-setup).

## Ersten Administrator einrichten

Starte das Bootstrap-Kommando mit dem Dienstkonto, der root-eigenen
`EnvironmentFile` und demselben Zustandsverzeichnis wie die Web-Unit.
Systemd liest die Datei und reicht die Werte an den Prozess weiter.

```sh
sudo systemd-run --wait --collect --pty --uid=bind-admin --gid=bind-admin \
    -p EnvironmentFile=/etc/bind-admin/bind-admin.env \
    -p StateDirectory=bind-admin -p StateDirectoryMode=0700 -p UMask=0077 \
    /usr/local/bin/bind-admin bootstrap-admin --email admin@example.com --username admin
sudo systemctl enable --now bind-admin.service
curl --fail --retry 5 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/healthz
```

Das Kommando fragt das Passwort zweimal verdeckt ab und legt den Administrator
einmalig in der gewählten Datenbank an. Melde dich auf
`http://127.0.0.1:8080/` an. Für den Zugriff von einem anderen
Rechner kannst du zunächst einen SSH-Tunnel mit
`ssh -N -L 8080:127.0.0.1:8080 operator@bind-host` verwenden.

Für PostgreSQL setze `BIND_ADMIN_AUTH_BACKEND=postgres` und
`BIND_ADMIN_POSTGRES_DSN` vor dem Bootstrap in der geschützten
Dienstumgebung. PostgreSQL 19 oder neuer muss erreichbar sein. Das App-Konto
braucht Zugriff auf sein Schema und Rechte zum Anlegen und Migrieren der
Konto- und App-Tabellen. Der Webdienst führt beim Start die App-Migrationen aus.
Verwende für Bootstrap und Webdienst dieselben Einstellungen.

## Installation prüfen

Führe `bind-setup` in der installierten Web-Unit aus. Damit erfasst
der JSON-Bericht auch die tatsächlichen systemd-Schreibfreigaben. Lege mit
`sudo systemctl edit --runtime --drop-in=90-bind-setup.conf bind-admin.service`
dieses temporäre Drop-in an.

```ini
[Service]
ExecStartPre=/usr/local/bin/bind-admin bind-setup
```

```sh
sudo systemctl restart bind-admin.service
sudo journalctl -b -u bind-admin.service -n 100 -o cat --no-pager
sudo rm /run/systemd/system/bind-admin.service.d/90-bind-setup.conf
sudo systemctl daemon-reload
```

Prüfe `mainConfig`, `workingDirectory`,
`readRoots`, `writeRoots`, `stateDirectory`
und die Werkzeugpfade. `control.available` bestätigt die Verbindung
zum RNDC-Kanal. Bei `permission denied` prüfe Dateirechte,
ACLs und `ReadWritePaths`. Meldet `named` selbst einen
Zugriffsfehler, prüfe zusätzlich das Kernel-Journal auf AppArmor-Meldungen.
Systemd-Aktionen erscheinen bei fehlender Delegation als nicht verfügbar.

Der Bericht prüft Voraussetzungen. Prüfe die Dateien zusätzlich mit
`named-checkconf -z` und `named-checkzone` aus der
effektiven BIND-Arbeitsumgebung. Verifiziere Version und Status des laufenden
BIND mit `rndc status` und eine bekannte Zone mit einer Anfrage an
den tatsächlichen DNS-Listener. Ein erfolgreiches `/healthz`
bestätigt den gestarteten Webdienst.

## Abweichende Pfade

Dieses Beispiel verwendet `/srv/bind-admin` für die BIND-Dateien
und `/var/lib/bind-admin-alt` für App-Daten. Erstelle die
Verzeichnisse und gewähre die benötigten Dateirechte.

```sh
sudo install -d -o root -g bind -m 0750 /srv/bind-admin/conf
sudo install -d -o bind -g bind -m 0750 /srv/bind-admin/cache
sudo install -d -o bind-admin -g bind -m 2750 /srv/bind-admin/zones
sudo setfacl -m u:bind-admin:r-x /srv/bind-admin/conf /srv/bind-admin/cache
```

Lege die angepasste BIND-Konfiguration unter
`/srv/bind-admin/conf/named.conf` ab. Erhalte die Leserechte für
`bind` und ergänze bei Bedarf gezielte ACLs für
`bind-admin`. Ergänze in `/etc/default/named` in
`OPTIONS` das Argument `-c /srv/bind-admin/conf/named.conf`
und behalte `-u bind` bei. Setze in der BIND-Konfiguration
`directory "/srv/bind-admin/cache";` und verwende die passenden
Masterfile-Pfade in den Zonendeklarationen.

Ergänze die Regeln aus [named.apparmor](../deploy/debian/named.apparmor)
in `/etc/apparmor.d/local/usr.sbin.named` und erhalte die
vorhandenen Regeln. Das Fragment erlaubt `named` das Lesen der
Konfiguration und der statischen Masterfiles sowie die Nutzung seines
Cache-Verzeichnisses. Lade anschließend das Paketprofil neu.

```sh
sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.named
```

Bearbeite die Dienstumgebung in `/etc/bind-admin/bind-admin.env`.

```ini
BIND_NAMED_CONF=/srv/bind-admin/conf/named.conf
BIND_WORK_DIR=/srv/bind-admin/cache
BIND_MANAGED_ZONES_DIR=/srv/bind-admin/zones
BIND_READ_ROOTS=/srv/bind-admin/conf:/srv/bind-admin/cache:/srv/bind-admin/zones
BIND_WRITE_ROOTS=/srv/bind-admin/zones
BIND_ADMIN_STATE_DIR=/var/lib/bind-admin-alt
```

Die Root-Listen ersetzen die Standardwerte. Ergänze weitere benötigte
Wurzeln, etwa `/usr/share/dns` bei einem Include an diesem Ort.
Der Debian-Dienst beginnt ohne eigenes `WorkingDirectory` unter
`/`. Die Paketkonfiguration verwendet absolute Includes vor
`options { directory ...; };`. Falls vorher relative Includes
aufgelöst werden, verwende für `BIND_WORK_DIR` das tatsächliche
Startverzeichnis von `named` oder setze dessen
`WorkingDirectory` passend.

Setze optional `BIND_RNDC_CONF` auf eine operatorverwaltete
`rndc.conf`, beispielsweise unter
`/srv/bind-admin/control`. Die App braucht Leserechte für die
Datei und alle darin referenzierten Schlüssel. Verwende
`BIND_RNDC_KEY` für eine alternative Schlüsseldatei im
Schlüsselmodus von `rndc`. Stimmen Host oder Port nicht mit den
Werkzeugvorgaben überein, gleiche `BIND_RNDC_SERVER` und
`BIND_RNDC_PORT` mit `controls` im laufenden BIND und
den RNDC-Aufrufen des BIND-Dienstes ab.

Ergänze zum Beispiel unter
`/etc/systemd/system/bind-admin.service.d/paths.conf` die passende
Schreibfreigabe. Setze den Modus beim Ersetzen von `StateDirectory` erneut
auf `0700`. Bei einem Wechsel des SQLite-Verzeichnisses migriere vorher bei
gestopptem Webdienst die bestehende Datenbank oder führe für eine neue
Installation den Bootstrap mit `StateDirectory=bind-admin-alt` aus.

```ini
[Service]
StateDirectory=
StateDirectory=bind-admin-alt
StateDirectoryMode=0700
ReadWritePaths=
ReadWritePaths=/srv/bind-admin/zones
```

Lade die Units mit `sudo systemctl daemon-reload` neu, prüfe die
geänderte BIND-Konfiguration und aktiviere sie in einem Wartungsfenster.
Starte BIND Admin neu und wiederhole die Installationsprüfung.

## Optionale systemd-Delegation

Ohne Delegation kann die App den Zustand der BIND-Unit beobachten. Für Start,
Stopp oder Neustart installiere `sudo` und verwende nur die dafür
gewünschten Regeln aus [bind-admin.sudoers](../deploy/debian/bind-admin.sudoers).
Passe den Unit-Namen bei einem abweichenden `BIND_UNIT` an. Die
Unit, ihre Drop-ins und von ihr als root ausgeführte Programme bleiben unter
Betreiberkontrolle.

```sh
sudo apt install sudo
sudo visudo -cf deploy/debian/bind-admin.sudoers
sudo install -o root -g root -m 0440 deploy/debian/bind-admin.sudoers /etc/sudoers.d/bind-admin
sudo visudo -c
sudo install -D -o root -g root -m 0644 deploy/debian/sudo-delegation.conf \
    /etc/systemd/system/bind-admin.service.d/sudo-delegation.conf
sudo systemctl daemon-reload
sudo systemctl restart bind-admin.service
```

Das Drop-in erlaubt `sudo` den für die drei wörtlichen Befehle
notwendigen Privilegwechsel. Prüfe die gewünschten Aktionen erneut mit
`bind-setup`. Für den Rückbau entferne die Sudoers-Datei und dieses
Drop-in, lade die Unit neu und starte BIND Admin erneut.
[Debian sudoers(5)](https://manpages.debian.org/trixie/sudo/sudoers.5.en.html)

## HTTPS mit nginx

Für den Zugriff über das Netzwerk verwende den öffentlichen HTTPS-Ursprung.
Das Beispiel verwendet nginx auf demselben Host. Hinterlege in
`/etc/bind-admin/bind-admin.env` diese Werte und ersetze den
Beispielhost durch deinen tatsächlichen DNS-Namen.

```ini
ADDR=127.0.0.1:8080
BASE_URL=https://bind-admin.example.com
BIND_ADMIN_TRUSTED_PROXY=127.0.0.1
```

Installiere bei Bedarf nginx. Passe die Zertifikatspfade und den Servernamen
in [bind-admin.nginx.conf](../deploy/debian/bind-admin.nginx.conf) an.
Die Konfiguration erhält den ursprünglichen `Host` und setzt
`X-Forwarded-Proto` auf `https`. Bei einem Proxy auf
einem anderen Host konfiguriere seine unmittelbare Quell-IP und beschränke
den Netzwerkzugriff auf den Backend-Port auf diese Adresse.

```sh
sudo install -o root -g root -m 0644 deploy/debian/bind-admin.nginx.conf \
    /etc/nginx/sites-available/bind-admin
sudo ln -s /etc/nginx/sites-available/bind-admin /etc/nginx/sites-enabled/bind-admin
sudo nginx -t
sudo systemctl reload nginx
sudo systemctl restart bind-admin.service
curl --fail --retry 5 --retry-connrefused --retry-delay 1 https://bind-admin.example.com/healthz
```

Melde dich anschließend über den HTTPS-Ursprung an. Der Webdienst prüft die
Proxy-Adresse, den Host und den Protokollheader. Sitzungscookies erhalten
unter HTTPS das Attribut `Secure`.
[nginx-Proxy-Modul](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)

Für `POST /zones/activate` und `POST /configuration/activate` wartet die
Beispielkonfiguration mit `proxy_read_timeout 180s` bis zu drei Minuten auf
Daten vom Webdienst. Der Dienst sendet das Ergebnis nach der Aktivierung
oder Wiederherstellung. Übernimm diese Frist für beide Routen auch bei
eigener Proxy-Konfiguration.
[nginx-Dokumentation zu proxy_read_timeout](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_read_timeout)

## Manuelle Wiederherstellung

Lege vor Wartungsarbeiten eine bekannte funktionierende Sicherung an.
Sichere die relevanten `named.conf`-Dateien, Includes,
statischen Masterfiles, RNDC-Dateien, AppArmor-Ergänzungen und Unit-Drop-ins
mit Besitzern, Modus und ACLs. Sichere die geschützte App-Umgebung separat.
Für eine SQLite-Dateikopie stoppe den Webdienst und warte, bis weitere
App-Kommandos beendet sind. Sichere das Zustandsverzeichnis vollständig.
Für PostgreSQL verwende eine konsistente Datenbanksicherung, etwa mit
`pg_dump`.

Ein offener Dateivorgang erscheint beim Start im Journal als
`BIND file transaction needs recovery` mit Unit und Vorgangs-ID. Unter
`BIND_ADMIN_STATE_DIR/bind-transactions-<Unit>/pending` enthält
`manifest.json` die Zielpfade, SHA-256-Prüfsummen und die ursprünglichen
Besitzer, Dateimodi und gegebenenfalls Zugriffs-ACLs. Die Dateien
`before-*` enthalten die dazugehörigen Originale. Bei einer entfernten
Zonendeklaration bleibt das Masterfile am bisherigen Pfad und erhält
ebenfalls eine Sicherung. Der Dienst legt seine Sicherungen im privaten
Zustandsordner ab. Halte ihn außerhalb der BIND-Lese- und Schreibwurzeln.

1. Stoppe `bind-admin.service` und koordiniere andere Änderungen am
   betroffenen BIND. Bewahre den laufenden DNS-Stand möglichst. Erfasse
   `systemctl status named.service`, das Unit-Journal, den
   RNDC-Status und den geladenen Zustand je betroffener Zone und View. Sichere
   den aktuellen fehlerhaften Dateistand geschützt für die Analyse.
2. Ermittle die letzte funktionierende Konfiguration und die betroffenen
   statischen Masterfiles. War die fehlerhafte Zone bereits mit neuer
   SOA-Serial sichtbar, verwende in der wiederherzustellenden Fassung eine
   gemäß RFC 1982 neuere Serial als die veröffentlichten Stände. Prüfe bei
   dynamischen, signierten oder übertragenen Zonen zuerst die zur Zone
   gehörenden Journale, Schlüssel und Datenquellen. Verwende dafür das
   passende Wiederherstellungsverfahren der BIND-Installation.
   [RFC 1982](https://www.rfc-editor.org/rfc/rfc1982)
3. Ersetze die identifizierten Dateien als Betreiber aus der Sicherung.
   Bereite pro Datei eine temporäre Kopie im Zielverzeichnis mit den
   vorgesehenen Besitzern, Modi und ACLs vor. Arbeite bei Symlinks mit den
   tatsächlichen Zieldateien. Benenne die Kopien nach der Prüfung mit
   `mv -T` auf den Zielpfad um. Prüfe vor der Aktivierung den
   vollständigen Include-Baum an seinen tatsächlichen Zielpfaden und alle
   betroffenen Zonen. Damit werden auch absolute Includes aus der
   wiederhergestellten Konfiguration geprüft.
4. Aktiviere Konfigurationsänderungen mit `rndc reconfig` und
   lade geänderte Masterfiles gezielt mit
   `rndc reload example.test IN internal`. Passe Zone, Klasse
   und View an. Bei der impliziten View entfällt das View-Argument.
   Verwende dieselbe RNDC-Verbindung wie im Normalbetrieb. Bei gestopptem
   `named` starte den Dienst erst nach erfolgreicher Dateiprüfung.
   [BIND-Kommandoreferenz](https://bind9.readthedocs.io/en/v9.20.32/manpages.html#rndc-name-server-control-utility)
5. Prüfe `rndc zonestatus example.test IN internal` für die
   geladene Serial und frage den DNS-Listener mit `dig` für
   SOA und betroffene Records ab. Verwende dafür eine Quelle und gegebenenfalls
   Authentisierung, die der betroffenen View entspricht. Prüfe das
   `named`-Journal. Starte BIND Admin nach erfolgreich geprüfter
   Wiederherstellung neu und kontrolliere erneut Status und Anmeldung.
   Archiviere vorher bei gestopptem Webdienst den Ordner `pending` unter
   einem freien Namen im selben geschützten Verzeichnis. Weitere
   Dateivorgänge sind bis dahin gesperrt. Abgeschlossene Dateivorgänge
   archiviert der Dienst dort unter ihrer Vorgangs-ID.

Für eine statische Zone mit Debian-Standardpfaden kann die Ersetzung so
aussehen. `saved` verweist auf eine geprüfte reguläre Sicherungsdatei mit
dem wiederherzustellenden Inhalt und der gültigen Serial.

```sh
target=/var/lib/bind/bind-admin/example.test.db
saved=/var/backups/bind-admin/good/example.test.db
staged=$(sudo mktemp "$(dirname "$target")/.restore.XXXXXX") &&
    sudo cp --preserve=mode,ownership,timestamps -- "$saved" "$staged" &&
    (cd /var/cache/bind && sudo -u bind named-checkzone example.test "$staged") &&
    sudo mv -T -- "$staged" "$target"
```

Prüfe anschließend den Stand am Zielpfad, bevor du ihn aktivierst.

```sh
cd /var/cache/bind
sudo -u bind named-checkconf -z /etc/bind/named.conf
```

## Isolierte Installationsprüfung

Der [Smoke-Test](../tests/debian/smoke.sh) benötigt eine frische Trixie-VM
mit aktivem AppArmor. Er belegt die Standardpfade, abweichende Pfade, die
HTTPS-Anmeldung und die Reaktion auf fehlende Rechte, Delegation und Werkzeuge.
Das Probe-Kommando läuft in der Web-Unit. Ein echtes
`named.service` beantwortet DNS-Abfragen unter dem erzwungenen
AppArmor-Profil. Der Test zeigt, dass `named` trotz passender
Dateirechte den abweichenden Konfigurationspfad erst nach der
AppArmor-Ergänzung öffnet.

Übertrage `bin/server`, `deploy/debian` und
`tests/debian` mit diesem Verzeichnisaufbau in die VM. Der Test
ersetzt BIND-Konfigurationsdateien und richtet Dienste ein. Verwende daher
eine entbehrliche VM.

```sh
sudo apt update
sudo apt install acl apparmor bind9 bind9-utils bind9-dnsutils curl jq nginx openssl sudo
sudo ./tests/debian/smoke.sh --disposable-vm
```

Die Installationsprüfung lief auf Trixie mit dem Debian-Paket BIND 9.20.30,
systemd 257.13 und AppArmor 4.1.0. Sie verwendet eine statische Primary-Zone,
SQLite und nginx. Die manuelle Wiederherstellung einer statischen Testzone
wurde durch einen gezielten Reload und die Abfrage der neuen Serial
bestätigt. Weitere Backend-, Versions- und Browserabläufe sind Teil der
[Freigabematrix](../PLAN.md#t55--freigabematrix-und-vollständige-abnahme).
