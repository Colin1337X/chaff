CREATE TABLE admission_operator (
  singleton INTEGER PRIMARY KEY CHECK (singleton=1),
  pin BLOB NOT NULL CHECK (length(pin)>0)
) STRICT;

CREATE TABLE admissions (
  resetId BLOB PRIMARY KEY REFERENCES candidates(resetId),
  offeredMs INTEGER NOT NULL CHECK (offeredMs>0),
  attestation BLOB CHECK (attestation IS NULL OR length(attestation)>0)
) STRICT;
