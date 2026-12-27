-- Downloaded catalog releases as signed (catalog.Bundle): checked again at every load, never trusted
-- for being here. 'staged' waits for a yes, 'approved' for the daemon.
CREATE TABLE IF NOT EXISTS catalogs (
	version TEXT PRIMARY KEY,
	state TEXT NOT NULL CHECK (state IN ('active', 'previous', 'staged', 'approved', 'rejected')),
	rollback INTEGER NOT NULL DEFAULT 0,
	index_json BLOB NOT NULL,
	signature BLOB NOT NULL,
	catalog BLOB NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS catalogs_one_per_state ON catalogs (state) WHERE state <> 'rejected';

-- The highest index serial seen (an older index is a replay) and the last check for a release.
CREATE TABLE IF NOT EXISTS catalog_check (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	serial INTEGER NOT NULL,
	checked_at INTEGER NOT NULL,
	succeeded_at INTEGER NOT NULL,
	error TEXT NOT NULL
);
