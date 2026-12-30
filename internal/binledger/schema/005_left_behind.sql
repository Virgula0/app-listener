-- Files a guarded path deleted or replaced while they had other names (guard_left_behind), so the next
-- start judges those names again.
CREATE TABLE IF NOT EXISTS left_behind (
	path TEXT NOT NULL,
	ino INTEGER NOT NULL,
	gen INTEGER NOT NULL,
	PRIMARY KEY (path, ino)
);
