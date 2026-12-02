CREATE TABLE IF NOT EXISTS persone (
  id TEXT PRIMARY KEY,
  nome TEXT, cognome TEXT, anno INTEGER, nascita TEXT, scuola TEXT, zona TEXT, tel TEXT, note TEXT,
  ruolo TEXT NOT NULL CHECK (ruolo IN ('staff','capo','pr')),
  parent TEXT,
  no_stat INTEGER NOT NULL DEFAULT 0, -- fuori dai grafici di anno, scuola e zona
  creato_da TEXT,
  aggiornato TEXT
);
CREATE INDEX IF NOT EXISTS persone_parent ON persone(parent);
CREATE TABLE IF NOT EXISTS locali (
  id TEXT PRIMARY KEY,
  nome TEXT NOT NULL,
  tipo TEXT NOT NULL CHECK (tipo IN ('locale','format')),
  eta_min INTEGER,
  misura TEXT -- solo format: 'persone' o 'incasso'
);
CREATE TABLE IF NOT EXISTS serate (
  id TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  nome TEXT,
  loc TEXT,
  fmt TEXT
);
CREATE TABLE IF NOT EXISTS risultati (
  serata_id TEXT NOT NULL,
  persona_id TEXT NOT NULL,
  b INTEGER NOT NULL DEFAULT 0,
  t INTEGER NOT NULL DEFAULT 0,
  e INTEGER NOT NULL DEFAULT 0, -- incasso tavoli in centesimi
  PRIMARY KEY (serata_id, persona_id)
);
CREATE INDEX IF NOT EXISTS risultati_persona ON risultati(persona_id);
CREATE TABLE IF NOT EXISTS utenti (
  email TEXT PRIMARY KEY,
  ruolo TEXT NOT NULL CHECK (ruolo IN ('admin','staff')),
  persona_id TEXT
);
CREATE TABLE IF NOT EXISTS impostazioni (
  chiave TEXT PRIMARY KEY, -- stagione_inizio, punti_persone, punti_euro, punti_segno
  valore TEXT
);

-- Link personali dei capi staff: aprono la pagina di compilazione senza login.
CREATE TABLE IF NOT EXISTS link (
  token TEXT PRIMARY KEY,
  persona_id TEXT NOT NULL UNIQUE,
  creato TEXT,
  uso TEXT,            -- ultimo accesso
  n INTEGER NOT NULL DEFAULT 0
);

-- Previsioni e tavoli delle serate: una sezione che vede solo l'amministratore,
-- scritta a mano come il foglio di calcolo da cui arriva.
CREATE TABLE IF NOT EXISTS prev_serate (
  id TEXT PRIMARY KEY,
  titolo TEXT NOT NULL,
  data TEXT,
  note TEXT,
  creato TEXT,
  aggiornato TEXT
);
CREATE TABLE IF NOT EXISTS prev_ris (   -- blocco RISULTATI: nome, previsione, reale
  serata_id TEXT NOT NULL,
  ord INTEGER NOT NULL,
  nome TEXT, prev REAL, reale REAL,
  PRIMARY KEY (serata_id, ord)
);
CREATE TABLE IF NOT EXISTS prev_tav (   -- blocco TAVOLI: chi l'ha portato, gruppo, posizione, persone stimate, prezzo
  serata_id TEXT NOT NULL,
  ord INTEGER NOT NULL,
  pr TEXT, nome TEXT, posizione TEXT, px REAL, prezzo REAL,
  coppia INTEGER,        -- stesso numero = stesso tavolo diviso fra piu' PR
  segnato INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (serata_id, ord)
);
