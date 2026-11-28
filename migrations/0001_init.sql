-- One vote per account and tool. `voter` is HMAC-SHA256(VOTER_KEY, "<provider>:<account id>"):
-- the table holds no account id and no login.
CREATE TABLE votes (
  tool       TEXT NOT NULL,
  voter      TEXT NOT NULL,
  score      INTEGER NOT NULL CHECK (score BETWEEN 1 AND 5),
  provider   TEXT NOT NULL CHECK (provider IN ('github', 'orcid')),
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tool, voter)
);

CREATE INDEX votes_by_voter ON votes (voter);

-- Each tool's count of votes at every score, rewritten from `votes` with every change.
CREATE TABLE tallies (
  tool TEXT PRIMARY KEY,
  n1   INTEGER NOT NULL DEFAULT 0,
  n2   INTEGER NOT NULL DEFAULT 0,
  n3   INTEGER NOT NULL DEFAULT 0,
  n4   INTEGER NOT NULL DEFAULT 0,
  n5   INTEGER NOT NULL DEFAULT 0
);

-- How many times a voter changed votes on one day (UTC). Earlier days are deleted with
-- the next change anyone makes.
CREATE TABLE throttle (
  voter   TEXT NOT NULL,
  day     TEXT NOT NULL,
  changes INTEGER NOT NULL,
  PRIMARY KEY (voter, day)
);

CREATE INDEX throttle_by_day ON throttle (day);

-- The ORCID record an author links to their GitHub account, filed under the account's
-- number. `github_login` is the account's name when it last signed in, and empty once
-- another account is seen under that name. Every column may be shown in the Tool Store.
CREATE TABLE orcid_links (
  github_id    TEXT PRIMARY KEY,
  github_login TEXT NOT NULL,
  orcid        TEXT NOT NULL,
  name         TEXT,
  linked_at    TEXT NOT NULL
);
