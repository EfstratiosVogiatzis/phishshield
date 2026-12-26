-- PhishShield Protokoll
-- Bewusst minimal: nur Zahlen, keine Mailinhalte.

CREATE TABLE IF NOT EXISTS pruefungen (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  zeit        TEXT    NOT NULL,   -- ISO-Zeitstempel, z.B. 2026-07-15T13:22:01.000Z
  kunde       TEXT    NOT NULL,   -- Firmen-Domain, z.B. "example.com"
  melder_hash TEXT    NOT NULL,   -- anonym, nicht rückführbar auf eine Person
  risiko      TEXT    NOT NULL,   -- sicher | verdaechtig | gefaehrlich
  score       INTEGER NOT NULL,   -- 0-100
  betreff     TEXT,               -- NUR bei "gefaehrlich", sonst NULL
  dauer_ms    INTEGER             -- Antwortzeit, für "unter 15 Sekunden" im Faktenblatt
);

CREATE INDEX IF NOT EXISTS idx_kunde_zeit ON pruefungen (kunde, zeit);
