CREATE TABLE cohorts (
  id BLOB PRIMARY KEY CHECK (length(id) = 32),
  conversationId BLOB NOT NULL REFERENCES conversations(id),
  sourceArchive BLOB NOT NULL CHECK (length(sourceArchive) = 32),
  sourceEpoch INTEGER NOT NULL CHECK (sourceEpoch BETWEEN 1 AND 4294967295),
  sourceManifest BLOB NOT NULL CHECK (length(sourceManifest) = 64),
  memberRev INTEGER NOT NULL CHECK (memberRev BETWEEN 1 AND 4294967295),
  generation INTEGER NOT NULL CHECK (generation BETWEEN 0 AND 4294967295),
  mode INTEGER NOT NULL CHECK (mode IN (2,3)),
  startedMs INTEGER NOT NULL CHECK (startedMs >= 0),
  observedMs INTEGER NOT NULL CHECK (observedMs >= startedMs),
  cutoffMs INTEGER CHECK (cutoffMs >= startedMs),
  locked INTEGER NOT NULL CHECK (locked IN (0,1)),
  FOREIGN KEY (conversationId, sourceArchive) REFERENCES archives(conversationId, archiveId),
  FOREIGN KEY (conversationId, memberRev) REFERENCES rosters(conversationId, memberRev)
) STRICT;

CREATE INDEX cohorts_elections ON cohorts(conversationId, startedMs) WHERE locked=1;
