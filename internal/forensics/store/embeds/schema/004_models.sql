-- v4: fitted models: data-only containers MACed under the forensics key (model.Seal). No
-- foreign key to datasets: a model outlives the dataset it was fitted on.
CREATE TABLE models (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	hash TEXT NOT NULL,
	card TEXT NOT NULL,
	created INTEGER NOT NULL,
	blob BLOB NOT NULL,
	mac BLOB NOT NULL,
	loaded INTEGER NOT NULL DEFAULT 0
);
-- One model scores at a time.
CREATE UNIQUE INDEX models_one_loaded ON models(loaded) WHERE loaded = 1;
