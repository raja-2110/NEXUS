CREATE TABLE IF NOT EXISTS users (
 id SERIAL PRIMARY KEY, email TEXT UNIQUE, password BYTEA,
 days INTEGER DEFAULT 30, muted INTEGER DEFAULT 0, network INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS credentials (
 digest TEXT PRIMARY KEY, owner INTEGER REFERENCES users, kind TEXT, expires DOUBLE PRECISION,
 id TEXT UNIQUE, created DOUBLE PRECISION, monitoring INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS records (
 seq BIGSERIAL PRIMARY KEY, owner INTEGER REFERENCES users, id TEXT UNIQUE,
 device TEXT, event TEXT, kind TEXT, observed TEXT, received DOUBLE PRECISION,
 target TEXT, origin TEXT, score INTEGER, reasons TEXT, facts TEXT, alert TEXT,
 UNIQUE(owner,device,event)
);
CREATE INDEX IF NOT EXISTS history ON records(owner,seq);
CREATE INDEX IF NOT EXISTS retention ON records(owner,received);
CREATE TABLE IF NOT EXISTS stream (
 seq BIGSERIAL PRIMARY KEY, owner INTEGER, record TEXT, kind TEXT, created DOUBLE PRECISION
);
CREATE INDEX IF NOT EXISTS replay ON stream(owner,seq);
CREATE TABLE IF NOT EXISTS invitations (
 digest TEXT PRIMARY KEY, expires DOUBLE PRECISION NOT NULL
);
ALTER TABLE records ADD COLUMN IF NOT EXISTS feedback TEXT CHECK (feedback IN ('too_high','reasonable','too_low'));
