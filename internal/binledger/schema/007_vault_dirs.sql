-- Where the vaults a daemon unlocked really are, by inode: after a crash their paths may name something else. name:
-- a file vault's, in that directory; else ''.
CREATE TABLE IF NOT EXISTS vault_dirs (
	root TEXT PRIMARY KEY,
	dev INTEGER NOT NULL,
	ino INTEGER NOT NULL,
	gen INTEGER NOT NULL,
	name TEXT NOT NULL
);
