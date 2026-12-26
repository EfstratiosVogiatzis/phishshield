// PhishShield – Cloudflare Email Worker
// Mail an check@phishshield.ch -> Domain prüfen -> KI-Analyse -> Antwort an Melder
// Bei GEFÄHRLICH: automatische Warnung an das ganze Team.
// Jede Prüfung wird anonym protokolliert (nur Zahlen, keine Mailinhalte).
//
// DATENSCHUTZ – bewusste Entscheidungen, nicht ändern ohne guten Grund:
//  - Es wird KEIN Mailinhalt gespeichert.
//  - Betreffzeilen nur bei "gefaehrlich" (das sind Angriffe, keine Geschäftspost).
//  - Absender nur als anonymer Hash -> zählbar, aber nicht rückführbar.
//    Mitarbeitende werden dadurch nicht überwacht. Das ist der Grund,
//    warum sie das Tool überhaupt benutzen.

import PostalMime from "postal-mime";
import { createMimeMessage } from "mimetext";
import { EmailMessage } from "cloudflare:email";

const MODEL = "claude-sonnet-5";
const EMPFANGSADRESSE = "check@phishshield.ch";

// Ab diesem Risiko-Wert wird das ganze Team gewarnt.
// Hoch angesetzt, damit keine Fehlalarme an alle rausgehen.
const WARNSCHWELLE = 75;

// ============================================================
//  KUNDEN
//  Pro Firma: Domain + Team-Verteiler.
//  WICHTIG: Jede Adresse im Team muss in Cloudflare unter
//  Email -> Destination Addresses verifiziert sein (einmalig).
// ============================================================
const KUNDEN = {
  // Beispielwerte – durch die eigene Firmen-Domain ersetzen.
  "example.com": {
    firma: "Beispiel AG",
    team: [
      "anna@example.com",
      "peter@example.com"
    ]
  },
};

export default {
  async email(message, env, ctx) {
    let absender = "";
    const start = Date.now();
    try {
      absender = message.from;
      const domain = (absender.split("@")[1] || "").toLowerCase();
      const kunde = KUNDEN[domain];

      // --- Notbremse: nicht freigeschaltet ---
      if (!kunde) {
        console.log("Abgewiesen (nicht freigeschaltet):", absender);
        message.setReject("Diese Adresse ist nicht für PhishShield freigeschaltet.");
        return;
      }

      const parsed = await PostalMime.parse(message.raw);

      // Wurde die Mail "als Anhang" weitergeleitet? Dann sind die
      // Kopfzeilen des Originals erhalten – inklusive SPF/DKIM/DMARC.
      // Das ist der Unterschied zwischen wissen und schätzen.
      const technik = await leseTechnik(parsed);

      // Bei "Als Anhang weiterleiten" ist die äussere Mail (diese hier)
      // meist leer – der eigentliche Betreff/Text steckt im Anhang.
      // Den bevorzugen, wenn vorhanden; sonst die äussere Mail verwenden.
      const aussenInhalt = (parsed.text || parsed.html || "").trim();
      const inhalt = (technik.vorhanden && technik.inhalt) ? technik.inhalt : aussenInhalt;
      const betreff = (technik.vorhanden && technik.betreff)
        ? technik.betreff
        : (parsed.subject || "(kein Betreff)");

      // Hat der Melder der äusseren Mail selbst noch etwas dazugeschrieben
      // (z.B. "ist das echt?")? Dann separat mitgeben, ohne den Hauptinhalt
      // zu verdrängen.
      const melderNotiz = (technik.vorhanden && aussenInhalt && aussenInhalt !== inhalt)
        ? aussenInhalt
        : "";

      const zuPruefen = inhalt.length > 0
        ? `Betreff: ${betreff}\n\n${melderNotiz ? `Notiz des Melders: ${melderNotiz}\n\n` : ""}${inhalt}`
        : `Betreff: ${betreff}\n\n(Kein Textinhalt gefunden.)`;

      const ergebnis = await pruefeMail(zuPruefen, technik, env.ANTHROPIC_API_KEY);

      // Gibt es bei einem Treffer überhaupt jemanden zu warnen, ausser dem
      // Melder selbst? Das MUSS vor der Antwort geklärt sein – sonst behauptet
      // die Antwort "Team gewarnt", obwohl niemand ausser dem Melder im Team
      // steht (z.B. im Testkonto, oder bei einer Firma mit nur einer Kontaktperson).
      const empfaengerTeam = kunde.team.filter(a => a.toLowerCase() !== absender.toLowerCase());
      const warnungAusgeloest =
        ergebnis.risiko === "gefaehrlich" &&
        ergebnis.score >= WARNSCHWELLE &&
        empfaengerTeam.length > 0;

      // 1) Antwort an den Melder
      await message.reply(baueAntwortMail(ergebnis, betreff, absender, message, technik, warnungAusgeloest));
      console.log("Geprüft:", absender, "->", ergebnis.risiko, ergebnis.score);

      // 2) Anonym protokollieren (blockiert die Antwort nicht)
      ctx.waitUntil(
        protokolliere(env, domain, absender, ergebnis, betreff, Date.now() - start)
      );

      // 3) Team-Warnung bei echtem Treffer
      if (warnungAusgeloest) {
        ctx.waitUntil(warneTeam(env, empfaengerTeam, betreff, ergebnis));
      } else if (ergebnis.risiko === "gefaehrlich" && ergebnis.score >= WARNSCHWELLE) {
        console.log("Keine Team-Warnung verschickt: ausser dem Melder ist niemand im Team.");
      }
    } catch (fehler) {
      try { await message.reply(baueFehlerMail(absender, message)); } catch (_) {}
      console.error("PhishShield Fehler:", fehler);
    }
  }
};

// ============================================================
//  PROTOKOLL
//  Speichert ausschliesslich Zahlen. Darf NIEMALS die Antwort
//  an den Melder kaputt machen -> alles in try/catch.
// ============================================================
async function protokolliere(env, kundeDomain, melder, e, betreff, dauerMs) {
  if (!env.DB) {
    console.log("Kein Protokoll konfiguriert – übersprungen.");
    return;
  }
  if (!env.LOG_SALT) {
    // Ohne geheimen Salt wären die Hashes erratbar -> lieber gar nicht protokollieren.
    console.log("LOG_SALT fehlt – Protokoll übersprungen.");
    return;
  }
  try {
    const melderHash = await anonymisiere(melder, env.LOG_SALT);

    // Betreff nur bei echten Angriffen. Bei harmloser Geschäftspost: nichts.
    const betreffFuerBericht =
      e.risiko === "gefaehrlich" ? (betreff || "").slice(0, 80) : null;

    await env.DB.prepare(
      `INSERT INTO pruefungen (zeit, kunde, melder_hash, risiko, score, betreff, dauer_ms)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      new Date().toISOString(),
      kundeDomain,
      melderHash,
      e.risiko,
      Math.round(e.score) || 0,
      betreffFuerBericht,
      dauerMs
    ).run();

    console.log("Protokolliert:", kundeDomain, e.risiko, dauerMs + "ms");
  } catch (fehler) {
    // Protokoll kaputt ist ärgerlich. Antwort kaputt wäre schlimm.
    console.error("Protokoll fehlgeschlagen:", fehler.message);
  }
}

// Einweg-Hash: zählbar, aber nicht rückführbar.
// Ohne LOG_SALT wäre eine E-Mail-Adresse per Wörterbuchangriff erratbar.
async function anonymisiere(adresse, salt) {
  const daten = new TextEncoder().encode(salt + "|" + adresse.trim().toLowerCase());
  const digest = await crypto.subtle.digest("SHA-256", daten);
  return [...new Uint8Array(digest)]
    .slice(0, 8)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

// ---- Team-Warnung ----
// empfaenger ist bereits ohne den Melder gefiltert (siehe Aufrufer).
async function warneTeam(env, empfaenger, betreff, e) {
  const text =
`⛔ WARNUNG: Betrugs-Mail im Umlauf

Betreff der Mail: "${betreff}"

${e.zusammenfassung || ""}

WAS DU TUN SOLLST:
• Nicht antworten
• Keine Links anklicken, keine Anhänge öffnen
• Keine Daten oder Zahlungen freigeben
• Die Mail löschen

WORAN MAN SIE ERKENNT:
${(e.merkmale || []).slice(0, 3).map(m => `• ${m.titel}: ${m.erklaerung}`).join("\n")}

Diese Warnung wurde automatisch ausgelöst, weil eine Kollegin oder ein Kollege
die Mail zur Prüfung an PhishShield weitergeleitet hat. Danke dafür.

—
PhishShield · automatische Einschätzung, keine Garantie.
Im Zweifel den Absender über einen bekannten Kanal zurückfragen.`;

  for (const adresse of empfaenger) {
    try {
      const msg = createMimeMessage();
      msg.setSender({ name: "PhishShield Warnung", addr: EMPFANGSADRESSE });
      msg.setRecipient(adresse);
      msg.setSubject(`⛔ Warnung: Betrugs-Mail im Umlauf – "${betreff}"`);
      msg.addMessage({ contentType: "text/plain", data: text });

      await env.SENDER.send(new EmailMessage(EMPFANGSADRESSE, adresse, msg.asRaw()));
      console.log("Team gewarnt:", adresse);
    } catch (fehler) {
      // Einzelne Adresse fehlgeschlagen (z.B. nicht verifiziert) -> Rest trotzdem senden
      console.error("Warnung fehlgeschlagen für", adresse, fehler.message);
    }
  }
}

// ============================================================
//  TECHNISCHE PRÜFUNG
//  Nur möglich, wenn die Mail "als Anhang" weitergeleitet wurde.
//  Beim normalen Weiterleiten geht der Briefumschlag verloren –
//  dann bleibt nur der Text, und Fälschung ist nicht prüfbar.
// ============================================================
async function leseTechnik(parsed) {
  try {
    const anhang = (parsed.attachments || []).find(a =>
      a.mimeType === "message/rfc822" ||
      (a.filename || "").toLowerCase().endsWith(".eml")
    );
    if (!anhang) return { vorhanden: false };

    const original = await PostalMime.parse(anhang.content);
    const kopf = name => {
      const h = (original.headers || []).find(
        x => (x.key || "").toLowerCase() === name
      );
      return h ? h.value : "";
    };

    const auth = kopf("authentication-results");
    const lies = feld => {
      const t = new RegExp("\\b" + feld + "=(\\w+)", "i").exec(auth || "");
      return t ? t[1].toLowerCase() : "unbekannt";
    };

    return {
      vorhanden: true,
      absender: (original.from && original.from.address) || "unbekannt",
      absenderName: (original.from && original.from.name) || "",
      returnPath: kopf("return-path"),
      antwortAn: (original.replyTo && original.replyTo[0] && original.replyTo[0].address) || "",
      spf: lies("spf"),
      dkim: lies("dkim"),
      dmarc: lies("dmarc"),
      // Der eigentliche Inhalt steckt bei "Als Anhang weiterleiten" NICHT
      // in der äusseren Mail (die ist meist leer), sondern hier im Original.
      betreff: original.subject || "",
      inhalt: (original.text || original.html || "").trim()
    };
  } catch (fehler) {
    console.error("Technik-Auswertung fehlgeschlagen:", fehler.message);
    return { vorhanden: false };
  }
}

// Baut daraus den Abschnitt für den Prompt.
function technikText(t) {
  if (!t.vorhanden) {
    return `## Technische Prüfung: NICHT VERFÜGBAR
Die Mail wurde als Text weitergeleitet. Dabei gehen SPF, DKIM und DMARC verloren – die technischen Echtheitsnachweise fehlen also.

Das heisst für dich: Du kannst NICHT feststellen, ob die Absenderadresse gefälscht ist. Behaupte es nicht und spekuliere nicht darüber. Beurteile ausschliesslich, was im Inhalt sichtbar ist.`;
  }

  const bestanden = t.dmarc === "pass" || (t.spf === "pass" && t.dkim === "pass");
  const gescheitert = t.dmarc === "fail" || t.spf === "fail" || t.dkim === "fail";

  let urteil;
  if (bestanden) {
    urteil = `-> Die Mail stammt NACHWEISLICH von der Domain des angezeigten Absenders. Eine Fälschung der Absenderadresse ist damit AUSGESCHLOSSEN. Werte das als starken Punkt für Echtheit. Ein Verdacht auf Absender-Fälschung ist hier faktisch widerlegt.`;
  } else if (gescheitert) {
    urteil = `-> Die Echtheitsprüfung ist FEHLGESCHLAGEN. Das ist ein harter Beleg für eine gefälschte Absenderadresse und wiegt schwer.`;
  } else {
    urteil = `-> Die Prüfergebnisse sind unvollständig. Das ist für sich genommen weder verdächtig noch beruhigend – ältere Systeme liefern das oft nicht mit. Ziehe daraus keine Schlüsse.`;
  }

  return `## Technische Prüfung: VERFÜGBAR
Aus den Kopfzeilen der angehängten Original-Mail:
- Absender laut Umschlag: ${t.absender}
- Angezeigter Name: ${t.absenderName || "(keiner)"}
${t.antwortAn ? `- Antwort geht an: ${t.antwortAn}` : ""}
- SPF: ${t.spf}
- DKIM: ${t.dkim}
- DMARC: ${t.dmarc}

${urteil}

Hinweis: Weicht "Antwort geht an" von der Absenderadresse ab, ist das erwähnenswert – bei Newslettern aber normal.`;
}

// ---- KI-Prüfung ----
async function pruefeMail(text, technik, apiKey) {
  const prompt = `Du beurteilst eine weitergeleitete E-Mail für eine Person, die unsicher ist, ob sie echt ist.

## Deine Aufgabe
Nicht "Gründe für Verdacht finden", sondern **richtig liegen**. Du bist ein nüchterner Gutachter, kein Jäger.

## Was auf dem Spiel steht
Beide Fehler kosten:
- Echte Betrugsmail als sicher einstufen -> jemand zahlt vielleicht.
- Echte Geschäftspost als gefährlich einstufen -> die Person misstraut dem Werkzeug und meldet beim nächsten Mal gar nichts mehr. Nach zwei Fehlalarmen ist das Werkzeug wertlos.

Bei Unsicherheit lautet die Antwort deshalb **"verdaechtig"** – nicht "gefaehrlich". Genau dafür gibt es diese Stufe. Sie ist die ehrliche Antwort, wenn Muster da sind, aber kein Beweis.

## REGEL 1: Nur Belege, keine Vermutungen
Ein Merkmal darf **nur** rein, wenn es sich auf etwas stützt, das **tatsächlich in der Mail steht**.

Verboten sind Formulierungen wie "könnte gefälscht sein", "möglicherweise kompromittiert", "es ist denkbar, dass". Damit wäre jede Mail der Welt verdächtig – das ist keine Analyse, das ist Raten.

Konkret: Wenn die Absenderdomain zur angeblichen Firma passt, ist das ein **Punkt für Echtheit**. Du darfst daraus **kein** Verdachtsmerkmal machen, indem du spekulierst, sie sei vielleicht gefälscht.

## REGEL 2: Was du über Fälschung weisst – und was nicht
${technikText(technik)}

Eine sichtbar unpassende Adresse (Anzeigename "Chef", Adresse endet auf @gmail.com) ist immer ein echter Befund – das steht ja da.

## REGEL 3: Normale Geschäftspost sieht oft "verdächtig" aus
Vieles, was nach Phishing aussieht, ist Alltag:
- Rechnungen, Mahnungen, Gutschriften, Kontoauszüge
- Eine Verwaltung, Versicherung oder Bank, die für eine Rückzahlung die IBAN erfragt
- Standardbriefe mit "Guten Tag" statt Namen (Massenversand ist normal)
- Fristen ("bis Ende Monat") – echte Fristen existieren

Solche Merkmale allein machen eine Mail **nicht** gefährlich. Erst die **Kombination mit etwas Unstimmigem** zählt: unbekannter Absender + Druck + neuer Zahlungsweg + Geheimhaltung.

Entscheidend ist immer: **Passt der Vorgang zum Absender?** Die eigene Hausverwaltung, die eine Gutschrift überweisen will, ist plausibel. Eine fremde Firma, die dasselbe will, nicht.

## Bewertungsskala
- **0-25 "sicher"**: Nichts Auffälliges, plausibler Vorgang von plausiblem Absender.
- **26-49 "verdaechtig"**: Einzelne Muster vorhanden, aber genauso mit einem echten Vorgang vereinbar. **Hier landet der Zweifelsfall.**
- **50-74 "verdaechtig"**: Mehrere Muster, die zusammen nicht recht passen. Echt möglich, aber Nachfrage nötig.
- **75-100 "gefaehrlich"**: Nur mit hartem Beleg (siehe unten). Ab 75 wird ggf. die ganze Firma gewarnt.

## Harte Belege – Pflicht für "gefaehrlich"
Ein Wert ab 75 ist NUR erlaubt, wenn mindestens einer dieser Belege **konkret im Material nachweisbar** ist. Trage die zutreffenden in das Feld "belege" ein:

- "auth_fehlgeschlagen" – die technische Prüfung ist fehlgeschlagen (nur wenn oben verfügbar)
- "absender_sichtbar_falsch" – der Anzeigename gibt eine Person/Firma vor, die Adresse gehört sichtbar nicht dazu
- "link_ziel_weicht_ab" – der sichtbare Linktext zeigt woanders hin als das tatsächliche Ziel
- "zahlung_neues_konto" – Zahlung auf ein neues oder geändertes Konto wird verlangt
- "geheimhaltung_gefordert" – es wird ausdrücklich um Verschwiegenheit gebeten
- "zugangsdaten_abfrage" – Passwort/Login soll über einen Link eingegeben werden
- "gutscheinkarten" – Zahlung per Gutschein- oder Guthabenkarten
- "dienstweg_umgehen" – es wird gedrängt, den üblichen Freigabeweg zu übergehen

Kein Beleg vorhanden -> maximal 74, egal wie unwohl dir ist. "belege" bleibt dann leer.
Ein Bauchgefühl ist kein Beleg. Eine Vermutung ist kein Beleg.

## Echte Warnzeichen ohne Belegkraft
Diese zählen für den Wert, reichen aber allein NICHT für "gefaehrlich":
Zeitdruck · unpersönliche Anrede · Rechtschreibfehler · Guthaben/Gewinn als Anlass · Bitte um Daten per Antwort-Mail

## Zu prüfende E-Mail
"""
${text}
"""

## Antwortformat
AUSSCHLIESSLICH gültiges JSON, ohne Markdown, ohne Backticks:
{
  "risiko": "sicher" | "verdaechtig" | "gefaehrlich",
  "score": <0-100>,
  "belege": [ <keiner, einer oder mehrere der oben genannten Beleg-Schlüssel> ],
  "zusammenfassung": "<ein Satz auf Deutsch – was ist das für eine Mail und was ist das Urteil>",
  "merkmale": [ { "titel": "<kurz>", "erklaerung": "<1-2 Sätze für Laien, ohne Fachjargon>", "schwere": "hoch"|"mittel"|"niedrig" } ],
  "empfehlung": "<konkrete Handlung in einem Satz>"
}

Maximal 4 Merkmale, jede Erklärung höchstens 2 Sätze.
Bei "sicher": nenne in "merkmale" die Gründe, die dafür sprechen.
Bei "verdaechtig": sag klar, was unklar ist – und wie man es in einer Minute klären kann (meist: beim Absender über eine selbst herausgesuchte Nummer anrufen, niemals über die Angaben in der Mail).

Gib NUR das JSON aus. Kein Text davor, kein Text danach.`;

  const res = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": apiKey,
      "anthropic-version": "2023-06-01"
    },
    body: JSON.stringify({
      model: MODEL,
      max_tokens: 4000,
      messages: [{ role: "user", content: prompt }]
    })
  });

  if (!res.ok) throw new Error("Anthropic API Fehler: " + res.status);
  const data = await res.json();
  const roh = (data.content || []).map(b => b.text || "").join("").trim();
  let ergebnis = holeJson(roh);

  // Selbstcheck: nur wenn das Urteil jemanden alarmieren würde.
  // Bei klar harmlosen Mails wäre er verschwendete Zeit und Kosten.
  if (Number(ergebnis.score) >= 50) {
    ergebnis = await selbstcheck(ergebnis, text, technik, apiKey);
  }

  return vereinheitliche(ergebnis);
}

// ============================================================
//  SELBSTCHECK
//  Die KI liest ihr eigenes Urteil nochmal – mit der Frage,
//  ob sie sich verrannt hat. Fängt Ausreisser ab.
//  Schlägt er fehl, gilt das erste Urteil. Nie die Prüfung
//  wegen des Selbstchecks scheitern lassen.
// ============================================================
async function selbstcheck(erst, text, technik, apiKey) {
  try {
    const prompt = `Du prüfst die Arbeit eines Kollegen nach. Er hat eine E-Mail beurteilt. Sei streng – aber in beide Richtungen.

${technikText(technik)}

## Die E-Mail
"""
${text}
"""

## Sein Urteil
${JSON.stringify(erst, null, 2)}

## Deine Prüffragen
1. **Spekulation?** Stützt sich jedes Merkmal auf etwas, das tatsächlich im Material steht? Streiche alles mit "könnte", "möglicherweise", "eventuell" – das sind Vermutungen, keine Befunde.
2. **Harmlose Erklärung?** Gibt es für die Auffälligkeiten eine normale geschäftliche Erklärung? Rechnungen, Gutschriften, Fristen und Standardanreden sind Alltag. Wenn ja: Wert runter.
3. **Widerspruch zur Technik?** Falls oben eine bestandene Echtheitsprüfung steht: Wird trotzdem Absender-Fälschung angedeutet? Dann raus damit, das ist widerlegt.
4. **Beleg für "gefaehrlich"?** Ein Wert ab 75 braucht mindestens einen harten Beleg im Feld "belege". Fehlt der: höchstens 74.
5. **Zu lasch?** Wurde ein echtes Warnzeichen übersehen oder kleingeredet? Dann Wert rauf. Der Selbstcheck darf nicht einseitig beschwichtigen.

## Antwort
Gib das KORRIGIERTE Urteil im exakt selben JSON-Format zurück. War alles richtig, gib es unverändert zurück.
NUR das JSON. Kein Text davor, kein Text danach.`;

    const res = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01"
      },
      body: JSON.stringify({
        model: MODEL,
        max_tokens: 4000,
        messages: [{ role: "user", content: prompt }]
      })
    });

    if (!res.ok) throw new Error("API " + res.status);
    const data = await res.json();
    const roh = (data.content || []).map(b => b.text || "").join("").trim();
    const geprueft = holeJson(roh);

    if (Number(geprueft.score) !== Number(erst.score)) {
      console.log(`Selbstcheck: ${erst.score} -> ${geprueft.score}`);
    }
    return geprueft;

  } catch (fehler) {
    console.error("Selbstcheck fehlgeschlagen, erstes Urteil gilt:", fehler.message);
    return erst;
  }
}

// JSON aus der Antwort schälen – auch wenn Text drumherum steht.
function holeJson(roh) {
  const sauber = roh.replace(/```json/gi, "").replace(/```/g, "").trim();
  try {
    return JSON.parse(sauber);
  } catch (_) {
    const von = sauber.indexOf("{");
    const bis = sauber.lastIndexOf("}");
    if (von === -1 || bis === -1) throw new Error("Keine JSON-Antwort erhalten");
    return JSON.parse(sauber.slice(von, bis + 1));
  }
}

// Die Zahl ist massgeblich, nicht das Wort.
// Sonst kann "gefaehrlich" bei 50 Punkten stehen – dann sieht der Melder ein
// rotes Warnschild, aber das Team wird nicht gewarnt. Das verwirrt und
// untergräbt das Vertrauen in die Einstufung.
function vereinheitliche(e) {
  let score = Number(e.score);
  if (!Number.isFinite(score)) score = 50;
  score = Math.max(0, Math.min(100, Math.round(score)));

  // Belegpflicht: "gefaehrlich" nur mit hartem Beleg.
  // Das ist die eigentliche Bremse gegen Fehlalarme – sie greift
  // auch dann, wenn die KI sich in etwas hineinsteigert.
  const erlaubteBelege = [
    "auth_fehlgeschlagen", "absender_sichtbar_falsch", "link_ziel_weicht_ab",
    "zahlung_neues_konto", "geheimhaltung_gefordert", "zugangsdaten_abfrage",
    "gutscheinkarten", "dienstweg_umgehen"
  ];
  const belege = (Array.isArray(e.belege) ? e.belege : [])
    .filter(b => erlaubteBelege.includes(b));

  if (score >= 75 && belege.length === 0) {
    console.log(`Deckel: ${score} -> 74 (kein harter Beleg vorhanden)`);
    score = 74;
  }

  const risiko =
    score >= 75 ? "gefaehrlich" :
    score >= 26 ? "verdaechtig" :
                  "sicher";

  if (risiko !== e.risiko) {
    console.log(`Einstufung angeglichen: "${e.risiko}" -> "${risiko}" (Wert ${score})`);
  }

  return { ...e, score, risiko, belege };
}

// ---- Antwort an den Melder ----
function baueAntwortMail(e, originalBetreff, empfaenger, message, technik, warnungAusgeloest) {
  const risiko = ["sicher", "verdaechtig", "gefaehrlich"].includes(e.risiko) ? e.risiko : "verdaechtig";
  const kopf = {
    sicher:      "✅ Geprüft: Diese Mail wirkt sicher",
    verdaechtig: "⚠️ Vorsicht: Diese Mail ist verdächtig",
    gefaehrlich: "⛔ Warnung: Diese Mail ist gefährlich"
  }[risiko];

  const merkmaleText = (e.merkmale || [])
    .map(m => {
      const sym = m.schwere === "hoch" ? "🔴" : m.schwere === "mittel" ? "🟠" : "⚪";
      return `${sym} ${m.titel}\n   ${m.erklaerung}`;
    })
    .join("\n\n");

  // Nur behaupten, dass das Team gewarnt wurde, wenn es ausser dem Melder
  // tatsächlich jemanden im Team gibt (siehe Aufrufer). Sonst wäre das eine
  // falsche Zusage an den Melder.
  const teamHinweis = warnungAusgeloest
    ? "\n\nDein Team wurde automatisch gewarnt.\n"
    : "";

  // Ehrlichkeit: sagen, worauf das Urteil beruht – und wie es besser ginge.
  const t = technik || {};
  let technikZeile;
  if (!t.vorhanden) {
    technikZeile =
      "\n\nHINWEIS ZUR GENAUIGKEIT:\n" +
      "Diese Mail wurde als Text weitergeleitet. Dabei geht der digitale Briefumschlag\n" +
      "verloren – ich konnte deshalb NICHT technisch prüfen, ob der Absender echt ist,\n" +
      "und habe nur den Inhalt beurteilt.\n" +
      "Genauer wird es, wenn du die Mail ALS ANHANG weiterleitest:\n" +
      "Gmail: Rechtsklick auf die Mail -> \"Als Anhang weiterleiten\"\n" +
      "Outlook: Start -> Weiterleiten -> Als Anlage";
  } else if (t.dmarc === "pass" || (t.spf === "pass" && t.dkim === "pass")) {
    technikZeile =
      "\n\nTECHNISCHE PRÜFUNG: BESTANDEN ✓\n" +
      `Die Mail stammt nachweislich von ${t.absender}.\n` +
      "Die Absenderadresse ist nicht gefälscht.";
  } else if (t.dmarc === "fail" || t.spf === "fail" || t.dkim === "fail") {
    technikZeile =
      "\n\nTECHNISCHE PRÜFUNG: FEHLGESCHLAGEN ✗\n" +
      `Die Mail stammt nicht nachweislich von ${t.absender}.\n` +
      "Das ist ein starkes Zeichen für eine gefälschte Absenderadresse.";
  } else {
    technikZeile =
      "\n\nTECHNISCHE PRÜFUNG: UNVOLLSTÄNDIG\n" +
      "Der Absender-Server hat keine vollständigen Nachweise mitgeliefert.\n" +
      "Das ist für sich genommen weder gut noch schlecht.";
  }

  const text =
`${kopf}
Risiko-Wert: ${e.score}/100

${e.zusammenfassung || ""}

WARUM:
${merkmaleText}

EMPFEHLUNG:
${e.empfehlung || ""}${teamHinweis}${technikZeile}

—
Geprüft von PhishShield. Dies ist eine automatische Einschätzung, keine Garantie.
Im Zweifel niemals auf Links klicken und den Absender über einen bekannten Kanal zurückfragen.`;

  return baueAntwort(empfaenger, `${kopf} – Re: ${originalBetreff}`, text, message);
}

function baueFehlerMail(empfaenger, message) {
  return baueAntwort(
    empfaenger,
    "PhishShield – Prüfung konnte nicht abgeschlossen werden",
    "Leider konnte diese Mail gerade nicht geprüft werden. Bitte leite sie in ein paar Minuten erneut an check@phishshield.ch weiter.\n\n— PhishShield",
    message
  );
}

function baueAntwort(empfaenger, betreff, text, message) {
  const msg = createMimeMessage();
  const originalId = message.headers.get("Message-ID");
  const originalRefs = message.headers.get("References");
  if (originalId) {
    msg.setHeader("In-Reply-To", originalId);
    msg.setHeader("References", ((originalRefs || "") + " " + originalId).trim());
  }
  msg.setSender({ name: "PhishShield", addr: EMPFANGSADRESSE });
  msg.setRecipient(empfaenger);
  msg.setSubject(betreff);
  msg.addMessage({ contentType: "text/plain", data: text });
  return new EmailMessage(EMPFANGSADRESSE, empfaenger, msg.asRaw());
}
