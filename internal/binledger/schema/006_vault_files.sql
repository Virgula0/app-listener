-- What each vault held when the daemon last stopped: a file missing from it at the next start was taken out
-- meanwhile. files: 12 bytes each, inode and generation, big-endian.
CREATE TABLE IF NOT EXISTS vault_files (
	root TEXT PRIMARY KEY,
	files BLOB NOT NULL
);
