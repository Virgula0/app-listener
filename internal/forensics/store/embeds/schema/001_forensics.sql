-- forensics.db v1. Hashes and MACs: see segments.go. uint64 values are stored bit-cast to INTEGER.
CREATE TABLE datasets (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	retention_sec INTEGER NOT NULL,
	max_size INTEGER NOT NULL,
	alert_budget INTEGER NOT NULL,
	created_ns INTEGER NOT NULL,
	-- head: newest sealed segment's hash; anchor: newest pruned one's, the first kept one's prev.
	head BLOB NOT NULL,
	anchor BLOB NOT NULL,
	pruned INTEGER NOT NULL,
	mac BLOB NOT NULL
);

CREATE TABLE segments (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	dataset TEXT NOT NULL REFERENCES datasets(id),
	start_ns INTEGER NOT NULL,
	end_ns INTEGER NOT NULL DEFAULT 0,
	rows INTEGER NOT NULL DEFAULT 0,
	size INTEGER NOT NULL DEFAULT 0,
	drops INTEGER NOT NULL DEFAULT 0,
	degraded TEXT NOT NULL DEFAULT '[]',
	prev BLOB,
	hash BLOB,
	mac BLOB,
	sealed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX segments_dataset ON segments(dataset, id);
-- One collection stream: at most one open segment in the whole store.
CREATE UNIQUE INDEX segments_one_open ON segments(sealed) WHERE sealed = 0;

CREATE TABLE records (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	segment INTEGER NOT NULL REFERENCES segments(id),
	dataset TEXT NOT NULL,
	kind INTEGER NOT NULL,
	op TEXT NOT NULL,
	wall INTEGER NOT NULL,
	ktime INTEGER NOT NULL,
	boot_id TEXT NOT NULL,
	pid INTEGER NOT NULL,
	start_time INTEGER NOT NULL,
	parent_boot_id TEXT NOT NULL,
	parent_pid INTEGER NOT NULL,
	parent_start_time INTEGER NOT NULL,
	uid INTEGER NOT NULL,
	exe_dev INTEGER NOT NULL,
	exe_ino INTEGER NOT NULL,
	exe_path TEXT NOT NULL,
	comm TEXT NOT NULL,
	file_dev INTEGER NOT NULL,
	file_ino INTEGER NOT NULL,
	path TEXT NOT NULL,
	dest TEXT NOT NULL,
	resource TEXT NOT NULL,
	endpoint TEXT NOT NULL,
	proto INTEGER NOT NULL,
	domain TEXT NOT NULL,
	bytes INTEGER NOT NULL,
	outcome INTEGER NOT NULL,
	hook TEXT NOT NULL,
	reason TEXT NOT NULL,
	count INTEGER NOT NULL
);
CREATE INDEX records_segment ON records(segment, id);
CREATE INDEX records_wall ON records(dataset, wall);
CREATE INDEX records_exe ON records(dataset, exe_dev, exe_ino);
CREATE INDEX records_file ON records(dataset, file_dev, file_ino);
CREATE INDEX records_proc ON records(dataset, boot_id, pid, start_time);

-- A finding is its doc.Finding JSON plus the columns findings ls filters on.
CREATE TABLE findings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	dataset TEXT NOT NULL,
	severity INTEGER NOT NULL,
	sources TEXT NOT NULL,
	wall INTEGER NOT NULL,
	body BLOB NOT NULL
);
CREATE INDEX findings_wall ON findings(wall);
CREATE TABLE finding_exes (
	finding INTEGER NOT NULL REFERENCES findings(id),
	dev INTEGER NOT NULL,
	ino INTEGER NOT NULL,
	PRIMARY KEY (finding, dev, ino)
);
CREATE TABLE finding_resources (
	finding INTEGER NOT NULL REFERENCES findings(id),
	resource TEXT NOT NULL,
	PRIMARY KEY (finding, resource)
);
CREATE TABLE verdicts (
	finding INTEGER PRIMARY KEY REFERENCES findings(id),
	verdict TEXT NOT NULL,
	updated_ns INTEGER NOT NULL
);
