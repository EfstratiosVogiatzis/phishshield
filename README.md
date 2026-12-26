# PhishShield

Prüfdienst für verdächtige E-Mails. Mitarbeitende leiten eine Mail an eine feste Adresse weiter und erhalten eine Risikoeinschätzung mit Begründung und Handlungsempfehlung als Antwort.

**Status:** online, in Weiterentwicklung. Gesucht werden Firmen für einen Pilotversuch.

## So funktioniert es

1. Eine verdächtige Mail wird weitergeleitet, am besten als Anhang.
2. Der Cloudflare Email Worker prüft, ob die Absender-Domain freigeschaltet ist.
3. Liegt das Original als Anhang bei, liest der Worker die Ergebnisse von SPF, DKIM und DMARC aus den Kopfzeilen.
4. Die Claude API beurteilt Inhalt und Technik zusammen.
5. Ab 50 Punkten prüft ein zweiter KI-Durchgang das erste Urteil nach.
6. Feste Regeln im Code kontrollieren das Ergebnis, dann geht die Antwort an die meldende Person.
7. Ab 75 Punkten kann zusätzlich das Team gewarnt werden.

| Punkte | Einstufung |
| --- | --- |
| 0–25 | sicher |
| 26–74 | verdächtig |
| 75–100 | gefährlich |

## Bremse gegen Fehlalarme

«Gefährlich» gibt es nur mit einem benannten Beleg, zum Beispiel einer fehlgeschlagenen Echtheitsprüfung, einem abweichenden Linkziel oder einer Zahlung auf ein neues Konto. Ohne Beleg begrenzt der Code den Wert auf 74, egal was die KI sagt.

## Datenschutz

- Der Mailinhalt wird nicht im Protokoll gespeichert.
- Meldende Personen erscheinen nur als gekürzter Hash mit geheimem Salt.
- Der Betreff wird nur bei gefährlichen Mails gespeichert.
- Zur Analyse wird der Inhalt an die Claude API von Anthropic übermittelt.

## Technik

Cloudflare Email Workers, Email Routing, D1 (SQL), JavaScript, Claude API, postal-mime, mimetext

```
src/worker.js    Ablauf, Prüfung, Regeln und Antwort-Mails
schema.sql       Tabelle für das anonyme Protokoll
wrangler.toml    Cloudflare-Konfiguration
docs/            Bebilderte Dokumentation und Projektbeitrag
```

## Einrichten

Voraussetzung: Cloudflare-Konto mit einer Domain, aktives Email Routing und ein Anthropic API Key.

```bash
npm install
npx wrangler d1 create phishshield-log
# database_id in wrangler.toml eintragen
npx wrangler d1 execute phishshield-log --remote --file=schema.sql
npx wrangler secret put ANTHROPIC_API_KEY
npx wrangler secret put LOG_SALT
npx wrangler deploy
```

In `src/worker.js` die `EMPFANGSADRESSE` und die Firmen unter `KUNDEN` anpassen. Danach im Cloudflare-Dashboard die Adresse unter Email Routing auf den Worker leiten. Team-Adressen müssen dort als Destination Address bestätigt sein.

## Grenzen

- Geprüft wird nur, was jemand aktiv weiterleitet.
- Ohne Original als Anhang lässt sich eine gefälschte Absenderadresse nicht technisch nachweisen.
- Jedes Ergebnis ist eine Einschätzung, keine Garantie.

## Mein Beitrag

Idee, Konzept, Abläufe und Gestaltung stammen von mir. Bei der technischen Umsetzung habe ich KI-Werkzeuge zur Unterstützung genutzt. Details stehen in [docs/projektbeitrag.pdf](docs/projektbeitrag.pdf), die Funktionsweise in [docs/dokumentation.pdf](docs/dokumentation.pdf).

## Autor

Efstratios Vogiatzis · [Lebenslauf-Website](https://efstratiosvogiatzis.github.io)
