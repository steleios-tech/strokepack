-- strokepack.io feedback and statistics. Privacy by design:
--  * no IP addresses are stored, only a two-letter country code;
--  * visits are kept as daily counts, never as one row per visit;
--  * the per-day visitor hashes that make "unique visitors" countable are
--    rolled up into a number and deleted after two days.

CREATE TABLE feedback (
	id          INTEGER PRIMARY KEY,
	ref         TEXT    NOT NULL UNIQUE CHECK (ref GLOB 'FB-[A-Z2-7][A-Z2-7][A-Z2-7][A-Z2-7][A-Z2-7][A-Z2-7][A-Z2-7][A-Z2-7]'),
	created_at  TEXT    NOT NULL,
	topic       TEXT    NOT NULL CHECK (topic IN ('evaluating', 'using', 'bug', 'feature', 'docs', 'other')),
	use_case    TEXT    NOT NULL DEFAULT '' CHECK (length(use_case) <= 200),
	message     TEXT    NOT NULL CHECK (length(message) BETWEEN 10 AND 5000),
	name        TEXT    NOT NULL DEFAULT '' CHECK (length(name) <= 100),
	email       TEXT    NOT NULL DEFAULT '' CHECK (length(email) <= 254),
	contact_ok  INTEGER NOT NULL DEFAULT 0 CHECK (contact_ok IN (0, 1)),
	country     TEXT    NOT NULL CHECK (length(country) = 2),
	status      TEXT    NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'read', 'done'))
);

-- Page views per day, page, country and referring site.
CREATE TABLE page_views (
	day       TEXT    NOT NULL,
	path      TEXT    NOT NULL,
	country   TEXT    NOT NULL,
	referrer  TEXT    NOT NULL DEFAULT '',
	views     INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (day, path, country, referrer)
) WITHOUT ROWID;

-- Today's and yesterday's visitor hashes (HMAC with a salt that changes daily).
CREATE TABLE visitor_hashes (
	day   TEXT NOT NULL,
	hash  TEXT NOT NULL,
	PRIMARY KEY (day, hash)
) WITHOUT ROWID;

-- Unique visitors per day, once the hashes of that day are deleted.
CREATE TABLE daily_visitors (
	day       TEXT    PRIMARY KEY,
	visitors  INTEGER NOT NULL
) WITHOUT ROWID;

-- Clicks on tracked links (GitHub, docs, feedback) per day and country.
CREATE TABLE link_clicks (
	day      TEXT    NOT NULL,
	target   TEXT    NOT NULL,
	country  TEXT    NOT NULL,
	clicks   INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (day, target, country)
) WITHOUT ROWID;

-- Files downloaded from strokepack.io itself.
CREATE TABLE site_downloads (
	day        TEXT    NOT NULL,
	file       TEXT    NOT NULL,
	country    TEXT    NOT NULL,
	downloads  INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (day, file, country)
) WITHOUT ROWID;

-- Daily snapshots of GitHub release asset download counts.
CREATE TABLE github_downloads (
	day        TEXT    NOT NULL,
	tag        TEXT    NOT NULL,
	asset      TEXT    NOT NULL,
	downloads  INTEGER NOT NULL,
	PRIMARY KEY (day, tag, asset)
) WITHOUT ROWID;

-- Append-only, hash-chained record of every change to feedback.
CREATE TABLE audit_log (
	id          INTEGER PRIMARY KEY,
	at          TEXT NOT NULL,
	actor       TEXT NOT NULL,
	action      TEXT NOT NULL,
	resource    TEXT NOT NULL,
	request_id  TEXT NOT NULL,
	country     TEXT NOT NULL,
	prev_hash   TEXT NOT NULL,
	hash        TEXT NOT NULL UNIQUE
);

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
	SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
	SELECT RAISE(ABORT, 'audit_log is append-only');
END;
