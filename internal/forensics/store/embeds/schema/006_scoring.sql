-- v6: where live scoring stands per dataset (wall ns), so that a daemon restart skips no episode.
-- since: episodes starting before it are not scored; next: the first step not finished.
CREATE TABLE scoring (
	dataset TEXT PRIMARY KEY REFERENCES datasets(id),
	since INTEGER NOT NULL,
	next INTEGER NOT NULL
);
