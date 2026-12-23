-- v7: what the findings list orders and groups on (doc.Finding.Lead), beside the bodies: reading a
-- column stored after one walks all of it. fillFindingKeys adds the findings already there.
CREATE TABLE finding_keys (
	finding INTEGER PRIMARY KEY REFERENCES findings(id),
	detector TEXT NOT NULL,
	exe_dev INTEGER NOT NULL,
	exe_ino INTEGER NOT NULL,
	score REAL NOT NULL
);
