-- v5: dataset to resume automatically on daemon restart unless explicitly stopped.
CREATE TABLE IF NOT EXISTS active_dataset (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	dataset TEXT NOT NULL REFERENCES datasets(id)
);
INSERT OR IGNORE INTO active_dataset (id, dataset)
	SELECT 1, dataset FROM segments WHERE sealed = 0 LIMIT 1;
