-- v2: baseline/detection phases, MACed tombstones for pruned segments, grouped repeats.
ALTER TABLE segments ADD COLUMN phase INTEGER NOT NULL DEFAULT 0;
-- Set when retention or the size cap removed the rows; MACs (dataset, id, hash).
ALTER TABLE segments ADD COLUMN pruned_mac BLOB;
-- 0 on a v1 dataset: the default cap.
ALTER TABLE datasets ADD COLUMN baseline_max_sec INTEGER NOT NULL DEFAULT 0;

CREATE TABLE finding_repeats (
	finding INTEGER NOT NULL REFERENCES findings(id),
	episode TEXT NOT NULL,
	detector TEXT NOT NULL,
	wall INTEGER NOT NULL,
	evidence TEXT NOT NULL,
	PRIMARY KEY (episode, detector)
);
CREATE INDEX finding_repeats_finding ON finding_repeats(finding);
