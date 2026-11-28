-- How many times each tool's bundles were downloaded, as GitHub counts them over every
-- release of the tool. Replaced whole by each reading.
CREATE TABLE downloads (
  tool  TEXT PRIMARY KEY,
  count INTEGER NOT NULL
);

-- What the service remembers about itself, one row each: when the downloads were last
-- read (downloads_at) and when a reading was last started (downloads_tried_at).
CREATE TABLE facts (
  name  TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
