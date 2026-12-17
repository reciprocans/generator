# Sternsinger-Generator 10.1 – Anmeldung & Administration

## Installation: Portainer (Docker Standalone)

1. Den bisherigen Stack unter **Stacks** öffnen und dessen YAML im Editor vollständig durch `sternsinger-portainer-v10-1.yml` ersetzen. Alternativ einen neuen Stack erstellen, sofern Port 6725 frei ist. Die YAML enthält die komplette Anwendung; kein Git-Repository und kein Build sind nötig.
2. Optional unter Environment variables `ADMIN_PASSWORD` mit einem eigenen starken Passwort (mindestens 12 Zeichen) anlegen. Nur beim Erststart mit leerer Datenbank relevant. Ohne Variable wird ein zufälliges Startpasswort erzeugt und einmalig im Container-Log angezeigt. Dieses bei der ersten Anmeldung ändern. Zugang zu Portainer-Logs vertraulich behandeln.
3. Stack aktualisieren/deployen. Die Adresse bleibt `http://SERVER-IP:6725` (falls der externe Port geändert wurde, entsprechend anpassen).
4. `http://SERVER-IP:6725/admin-login` öffnen und mit dem Administrator-Passwort anmelden.
5. Unter Teilnehmer-PIN einen PIN mit 6–12 Ziffern speichern; empfohlen sind 8 oder mehr zufällige Ziffern. Den PIN nur an die Gruppe weitergeben. Teilnehmende öffnen die Startadresse und melden sich mit diesem PIN an.

## Korrektur in Version 10.1

Der externe Port ist 6725, intern bleibt der Server auf 8080. Beide YAML-Dateien enthalten die vollständige Anwendung und starten über einen Python-Bootstrap statt Shell/Tar. Die vier App-Dateien werden bei jedem Start in ein neues temporäres Verzeichnis geschrieben. Dadurch entfällt die Abhängigkeit von `/app/server.py` und lokalen Bind-Mounts. Nutze beim Update denselben Stacknamen und behalte `sternsinger_data:/data` bei. Entferne ggf. manuell hinzugefügte Mounts oder abweichende Startbefehle. Bei einem Reverse Proxy ggf. den Zielport auf 6725 ändern.

## Teilnehmer

Alle Layouts, Farben, Avatare und rollenabhängigen Fragen aus 9.2 bleiben erhalten. Name und Rolle sind zur Abgabe erforderlich; Alter und weitere Angaben sind freiwillig. Beim Abgeben oder beim Benutzen der Download-/Drucken-Schaltflächen werden PDF und PNG gemeinsam gespeichert. Unveränderte, wiederholt über dieselbe Sitzung abgegebene Dokumente werden anhand ihres Inhalts dedupliziert. Entwürfe werden nicht gespeichert. Drucken direkt aus dem Browser-Menü außerhalb der App kann die Abgabe umgehen.

## Administration

- PIN vergeben, ändern oder würfeln; der alte PIN ist nicht auslesbar, sondern kann neu gesetzt werden. Änderung beendet Teilnehmer-Sitzungen.
- Eigenes Administrator-Passwort ändern.
- Liste der Steckbriefe mit Name, Alter, Aufgabe und Abgabezeit; Suche; PNG-Vorschau; PDF-/PNG-Einzeldownload; ZIP aller Dokumente; Löschung einzelner Dokumente.
- Gespeicherte Dokumente sind nur nach Administrator-Anmeldung abrufbar. Teilnehmer können keine Liste oder fremden Dokumente abrufen.

## Betrieb und Datenschutz

Alle Dokumente und Einstellungen liegen in einer SQLite-Datenbank im benannten Volume `sternsinger_data` (Docker ergänzt normalerweise den Stacknamen). Stack-Updates und Container-Neustarts erhalten dieses Volume. **Nicht das Volume löschen**, solange die Daten gebraucht werden. Für eine konsistente Sicherung den Container vor dem Kopieren des Volume-Inhalts stoppen; Sicherungen ebenfalls schützen. Beim Löschen eines Steckbriefs können alte Sicherungen weiterhin Kopien enthalten.

Passwort und PIN werden gesalzen gehasht, Sitzungen werden serverseitig kontrolliert, Anmeldeversuche begrenzt. Es werden keine externen KI-Dienste genutzt. Ein Gruppen-PIN identifiziert keine einzelne Person und ersetzt keine individuelle Benutzerverwaltung. Dateien werden nicht auf Schadsoftware geprüft; Downloads nur mit aktueller Software öffnen. Die App besitzt keine eigene TLS-Terminierung. Für Zugriff über das Internet oder nicht vertrauenswürdige Netze zwingend HTTPS über einen Reverse Proxy nutzen, `COOKIE_SECURE=true` setzen und direkten HTTP-Port gegen öffentlichen Zugriff absichern. Bei Reverse Proxy die Anfragen auf diese App weiterleiten; Upload-Limit mindestens 28 MiB vorsehen. Keine öffentliche Freigabe ohne Prüfung der Sicherheits- und Datenschutzanforderungen, insbesondere bei Kinderdaten. Vor der Nutzung Einwilligungen/Rechtsgrundlage, Informationspflichten, Zugriff und Löschfristen mit der verantwortlichen Stelle klären. Der Admin muss nicht mehr erforderliche Dokumente löschen; automatische Löschfristen sind nicht eingebaut.

## Alternativ lokal mit Docker Compose

ZIP entpacken, in den Projektordner wechseln, `docker compose up -d`. Die HTML-Dateien allein funktionieren nicht vollständig, weil Anmeldung und Speicherung einen Server benötigen. Ohne Docker kann man die App mit Python 3.12+ lokal testen: `DATA_DIR=./data PORT=6725 python server.py` (Linux/macOS); dann `http://localhost:6725` aufrufen. Erststartpasswort im Terminal.

## Teststatus der Korrektur

Der exakte Python-Startcode aus der YAML wurde lokal ausgeführt; HTTP-Anmeldung, PIN-Vergabe und Erhalt von Einstellungen nach Neustart wurden geprüft. Docker/Portainer selbst ist hier nicht verfügbar. Die Anwendungsdateien sind gegenüber der hochgeladenen V10 unverändert.

## Teststatus der ursprünglichen V10

Ein Browsertest des Generators mit API-Testbrücke (Abgabe, PDF-Download, Dateiname, Deduplizierung), JavaScript-Syntax sowie HTTP/API-Tests für Anmeldung, Zugriffstrennung, PIN-Wechsel, CSRF, Speicherung, Deduplizierung, Vorschau, Einzel-/ZIP-Download, Löschung und Abmeldung wurden ausgeführt. Die Installation auf einem echten Portainer-Server und die Sicherheitsprüfung für einen öffentlichen Betrieb sind nicht Bestandteil dieser Tests.
