-- v3: record strings live once per segment in strings (id 0 = ""), and records lose their dataset
-- column (a segment's): together about a third of v2's bytes on disk. Hashes cover the resolved
-- text (record_text), so the layout is not part of what a MAC binds.
CREATE TABLE strings (
	id INTEGER PRIMARY KEY,
	segment INTEGER NOT NULL REFERENCES segments(id),
	s TEXT NOT NULL
);
CREATE UNIQUE INDEX strings_value ON strings(s, segment);
CREATE INDEX strings_segment ON strings(segment);

INSERT INTO strings (segment, s)
	SELECT DISTINCT segment, v FROM (
		SELECT segment, op AS v FROM records
		UNION ALL SELECT segment, boot_id FROM records
		UNION ALL SELECT segment, parent_boot_id FROM records
		UNION ALL SELECT segment, exe_path FROM records
		UNION ALL SELECT segment, comm FROM records
		UNION ALL SELECT segment, path FROM records
		UNION ALL SELECT segment, dest FROM records
		UNION ALL SELECT segment, resource FROM records
		UNION ALL SELECT segment, endpoint FROM records
		UNION ALL SELECT segment, domain FROM records
		UNION ALL SELECT segment, hook FROM records
		UNION ALL SELECT segment, reason FROM records
	) WHERE v != '' ORDER BY segment, v;

CREATE TABLE records_v3 (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	segment INTEGER NOT NULL REFERENCES segments(id),
	kind INTEGER NOT NULL,
	op INTEGER NOT NULL,
	wall INTEGER NOT NULL,
	ktime INTEGER NOT NULL,
	boot_id INTEGER NOT NULL,
	pid INTEGER NOT NULL,
	start_time INTEGER NOT NULL,
	parent_boot_id INTEGER NOT NULL,
	parent_pid INTEGER NOT NULL,
	parent_start_time INTEGER NOT NULL,
	uid INTEGER NOT NULL,
	exe_dev INTEGER NOT NULL,
	exe_ino INTEGER NOT NULL,
	exe_path INTEGER NOT NULL,
	comm INTEGER NOT NULL,
	file_dev INTEGER NOT NULL,
	file_ino INTEGER NOT NULL,
	path INTEGER NOT NULL,
	dest INTEGER NOT NULL,
	resource INTEGER NOT NULL,
	endpoint INTEGER NOT NULL,
	proto INTEGER NOT NULL,
	domain INTEGER NOT NULL,
	bytes INTEGER NOT NULL,
	outcome INTEGER NOT NULL,
	hook INTEGER NOT NULL,
	reason INTEGER NOT NULL,
	count INTEGER NOT NULL
);

INSERT INTO records_v3 SELECT r.id, r.segment, r.kind,
	COALESCE((SELECT id FROM strings WHERE s = r.op AND segment = r.segment), 0),
	r.wall, r.ktime,
	COALESCE((SELECT id FROM strings WHERE s = r.boot_id AND segment = r.segment), 0),
	r.pid, r.start_time,
	COALESCE((SELECT id FROM strings WHERE s = r.parent_boot_id AND segment = r.segment), 0),
	r.parent_pid, r.parent_start_time, r.uid, r.exe_dev, r.exe_ino,
	COALESCE((SELECT id FROM strings WHERE s = r.exe_path AND segment = r.segment), 0),
	COALESCE((SELECT id FROM strings WHERE s = r.comm AND segment = r.segment), 0),
	r.file_dev, r.file_ino,
	COALESCE((SELECT id FROM strings WHERE s = r.path AND segment = r.segment), 0),
	COALESCE((SELECT id FROM strings WHERE s = r.dest AND segment = r.segment), 0),
	COALESCE((SELECT id FROM strings WHERE s = r.resource AND segment = r.segment), 0),
	COALESCE((SELECT id FROM strings WHERE s = r.endpoint AND segment = r.segment), 0),
	r.proto,
	COALESCE((SELECT id FROM strings WHERE s = r.domain AND segment = r.segment), 0),
	r.bytes, r.outcome,
	COALESCE((SELECT id FROM strings WHERE s = r.hook AND segment = r.segment), 0),
	COALESCE((SELECT id FROM strings WHERE s = r.reason AND segment = r.segment), 0),
	r.count
	FROM records r ORDER BY r.id;

-- Record ids are never reused (a pruned segment's ids stay taken): carry the sequence over.
INSERT INTO sqlite_sequence (name, seq) SELECT 'records_v3', 0
	WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'records_v3');
UPDATE sqlite_sequence SET seq = MAX(seq, COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'records'), 0))
	WHERE name = 'records_v3';

DROP TABLE records;
ALTER TABLE records_v3 RENAME TO records;

CREATE INDEX records_segment ON records(segment, id);
CREATE INDEX records_wall ON records(segment, wall);
CREATE INDEX records_exe ON records(segment, exe_dev, exe_ino);
CREATE INDEX records_file ON records(segment, file_dev, file_ino);
CREATE INDEX records_proc ON records(segment, boot_id, pid, start_time);

-- record_text is records with their strings resolved; *_sid are the raw ids filters match on.
-- A dangling id reads as "", which no hash of a non-empty string matches (Verify fails).
CREATE VIEW record_text AS SELECT r.id, r.segment, r.kind,
	COALESCE((SELECT s FROM strings WHERE id = r.op), '') AS op,
	r.wall, r.ktime,
	COALESCE((SELECT s FROM strings WHERE id = r.boot_id), '') AS boot_id,
	r.pid, r.start_time,
	COALESCE((SELECT s FROM strings WHERE id = r.parent_boot_id), '') AS parent_boot_id,
	r.parent_pid, r.parent_start_time, r.uid, r.exe_dev, r.exe_ino,
	COALESCE((SELECT s FROM strings WHERE id = r.exe_path), '') AS exe_path,
	COALESCE((SELECT s FROM strings WHERE id = r.comm), '') AS comm,
	r.file_dev, r.file_ino,
	COALESCE((SELECT s FROM strings WHERE id = r.path), '') AS path,
	COALESCE((SELECT s FROM strings WHERE id = r.dest), '') AS dest,
	COALESCE((SELECT s FROM strings WHERE id = r.resource), '') AS resource,
	COALESCE((SELECT s FROM strings WHERE id = r.endpoint), '') AS endpoint,
	r.proto,
	COALESCE((SELECT s FROM strings WHERE id = r.domain), '') AS domain,
	r.bytes, r.outcome,
	COALESCE((SELECT s FROM strings WHERE id = r.hook), '') AS hook,
	COALESCE((SELECT s FROM strings WHERE id = r.reason), '') AS reason,
	r.count,
	r.boot_id AS boot_sid, r.resource AS resource_sid, r.endpoint AS endpoint_sid, r.domain AS domain_sid
	FROM records r;
