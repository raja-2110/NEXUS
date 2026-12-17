PRAGMA journal_mode=WAL;
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, email TEXT UNIQUE, password BLOB,
 days INTEGER DEFAULT 30, muted INTEGER DEFAULT 0, network INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS credentials (
 digest TEXT PRIMARY KEY, owner INTEGER REFERENCES users, kind TEXT, expires REAL,
 id TEXT UNIQUE, created REAL, monitoring INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS records (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, owner INTEGER REFERENCES users, id TEXT UNIQUE,
 device TEXT, event TEXT, kind TEXT, observed TEXT, received REAL,
 target TEXT, origin TEXT, score INTEGER, reasons TEXT, facts TEXT, alert TEXT,
 feedback TEXT CHECK (feedback IN ('too_high','reasonable','too_low')),
 UNIQUE(owner,device,event)
);
CREATE INDEX IF NOT EXISTS history ON records(owner,seq);
CREATE INDEX IF NOT EXISTS retention ON records(owner,received);
CREATE TABLE IF NOT EXISTS stream (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, owner INTEGER, record TEXT, kind TEXT, created REAL
);
CREATE INDEX IF NOT EXISTS replay ON stream(owner,seq);
CREATE TABLE IF NOT EXISTS invitations (digest TEXT PRIMARY KEY, expires REAL NOT NULL);
PRAGMA user_version=1;
COMMIT;
