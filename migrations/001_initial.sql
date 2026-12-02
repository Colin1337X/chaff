CREATE TABLE schema_version (
  version INTEGER PRIMARY KEY CHECK (version > 0),
  digest BLOB NOT NULL CHECK (length(digest) = 64),
  appliedMs INTEGER NOT NULL CHECK (appliedMs >= 0)
) STRICT;

CREATE TABLE guarded_state (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  installationId BLOB NOT NULL CHECK (length(installationId) = 32),
  counter INTEGER NOT NULL CHECK (counter >= 0),
  lastOpDigest BLOB NOT NULL CHECK (length(lastOpDigest) = 64)
) STRICT;

CREATE TABLE accounts (
  id BLOB PRIMARY KEY CHECK (length(id) = 32),
  handle TEXT NOT NULL COLLATE BINARY UNIQUE
    CHECK (length(handle) BETWEEN 3 AND 32 AND handle NOT GLOB '*[^a-z0-9_]*'),
  passwordBlob BLOB NOT NULL CHECK (length(passwordBlob) = 62),
  genesis BLOB NOT NULL CHECK (length(genesis) > 0),
  genesisSig BLOB NOT NULL CHECK (length(genesisSig) = 4627),
  revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 4294967295),
  head BLOB NOT NULL CHECK (length(head) = 64),
  authRevision INTEGER NOT NULL DEFAULT 1 CHECK (authRevision BETWEEN 1 AND 4294967295)
) STRICT;

CREATE TABLE credentials (
  credentialId BLOB PRIMARY KEY CHECK (length(credentialId) BETWEEN 1 AND 1023),
  accountId BLOB NOT NULL REFERENCES accounts(id),
  publicKey BLOB NOT NULL CHECK (length(publicKey) BETWEEN 1 AND 65536),
  counter INTEGER NOT NULL CHECK (counter BETWEEN 0 AND 4294967295),
  transports BLOB NOT NULL CHECK (length(transports) BETWEEN 2 AND 512),
  deviceType TEXT NOT NULL CHECK (deviceType IN ('singleDevice', 'multiDevice')),
  backedUp INTEGER NOT NULL CHECK (backedUp IN (0, 1) AND (backedUp = 0 OR deviceType = 'multiDevice'))
) STRICT;
CREATE INDEX credentials_account ON credentials(accountId);

CREATE TABLE devices (
  id BLOB PRIMARY KEY CHECK (length(id) = 32),
  accountId BLOB NOT NULL REFERENCES accounts(id),
  signPk BLOB NOT NULL UNIQUE CHECK (length(signPk) = 2592),
  kemPk BLOB NOT NULL UNIQUE CHECK (length(kemPk) = 1568),
  firstRev INTEGER NOT NULL CHECK (firstRev BETWEEN 1 AND 4294967295),
  revokeRev INTEGER CHECK (revokeRev > firstRev AND revokeRev <= 4294967295),
  UNIQUE (id, accountId)
) STRICT;
CREATE INDEX devices_account ON devices(accountId, revokeRev);

CREATE TABLE events (
  accountId BLOB NOT NULL REFERENCES accounts(id),
  revision INTEGER NOT NULL CHECK (revision BETWEEN 2 AND 4294967295),
  event BLOB NOT NULL CHECK (length(event) > 0),
  head BLOB NOT NULL CHECK (length(head) = 64),
  PRIMARY KEY (accountId, revision),
  UNIQUE (accountId, head)
) STRICT;

CREATE TABLE sessions (
  tokenHash BLOB PRIMARY KEY CHECK (length(tokenHash) = 64),
  publicId BLOB NOT NULL UNIQUE CHECK (length(publicId) = 32),
  accountId BLOB REFERENCES accounts(id),
  deviceId BLOB,
  csrfHash BLOB NOT NULL CHECK (length(csrfHash) = 64),
  level INTEGER NOT NULL CHECK (level IN (1, 2, 3)),
  created INTEGER NOT NULL CHECK (created >= 0),
  idleUntil INTEGER NOT NULL CHECK (idleUntil >= created),
  absoluteUntil INTEGER NOT NULL CHECK (absoluteUntil >= idleUntil),
  uvUntil INTEGER NOT NULL CHECK (uvUntil BETWEEN 0 AND absoluteUntil),
  revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
  CHECK ((level = 1 AND accountId IS NULL AND deviceId IS NULL)
    OR (level = 2 AND accountId IS NOT NULL AND deviceId IS NULL)
    OR (level = 3 AND accountId IS NOT NULL AND deviceId IS NOT NULL)),
  FOREIGN KEY (deviceId, accountId) REFERENCES devices(id, accountId)
) STRICT;
CREATE INDEX sessions_account ON sessions(accountId, revoked);
CREATE INDEX sessions_device ON sessions(deviceId, revoked);
CREATE INDEX sessions_expiry ON sessions(idleUntil);

CREATE TABLE challenges (
  id BLOB PRIMARY KEY CHECK (length(id) = 32),
  sessionId BLOB NOT NULL REFERENCES sessions(publicId) ON DELETE CASCADE,
  action TEXT NOT NULL CHECK (action IN ('register', 'login', 'uv', 'passkey-add', 'bind', 'enroll')),
  accountId BLOB NOT NULL CHECK (length(accountId) = 32),
  origin TEXT NOT NULL CHECK (length(origin) > 0),
  rpId TEXT NOT NULL CHECK (length(rpId) > 0),
  deadline INTEGER NOT NULL CHECK (deadline >= 0),
  consumed INTEGER NOT NULL CHECK (consumed IN (0, 1)),
  handle TEXT COLLATE BINARY,
  passwordBlob BLOB CHECK (length(passwordBlob) = 62),
  authRevision INTEGER CHECK (authRevision BETWEEN 1 AND 4294967295),
  throttleAccount BLOB CHECK (length(throttleAccount) = 32),
  throttleIp BLOB CHECK (length(throttleIp) = 32),
  throttleWindow INTEGER CHECK (throttleWindow >= 0),
  CHECK ((action = 'register' AND consumed = 0 AND handle IS NOT NULL AND passwordBlob IS NOT NULL)
    OR ((action <> 'register' OR consumed = 1) AND handle IS NULL AND passwordBlob IS NULL)),
  CHECK ((action = 'login' AND authRevision IS NOT NULL AND throttleAccount IS NOT NULL
      AND throttleIp IS NOT NULL AND throttleWindow IS NOT NULL)
    OR (action <> 'login' AND authRevision IS NULL AND throttleAccount IS NULL
      AND throttleIp IS NULL AND throttleWindow IS NULL))
) STRICT;
CREATE UNIQUE INDEX challenges_reserved_handle ON challenges(handle) WHERE handle IS NOT NULL;
CREATE INDEX challenges_scope ON challenges(sessionId, action, consumed, deadline);
CREATE INDEX challenges_expiry ON challenges(deadline);
CREATE INDEX challenges_account ON challenges(accountId);

CREATE TABLE enrollments (
  id BLOB PRIMARY KEY CHECK (length(id) = 32),
  accountId BLOB NOT NULL REFERENCES accounts(id),
  ownerSession BLOB NOT NULL CHECK (length(ownerSession) = 32),
  enroll BLOB NOT NULL CHECK (length(enroll) > 0),
  sig BLOB NOT NULL CHECK (length(sig) = 4627),
  deadline INTEGER NOT NULL CHECK (deadline >= 0),
  state INTEGER NOT NULL CHECK (state IN (1, 2, 3))
) STRICT;
CREATE INDEX enrollments_account ON enrollments(accountId, state, deadline);

CREATE TABLE invites (
  id BLOB PRIMARY KEY CHECK (length(id) = 32),
  lowAccount BLOB NOT NULL REFERENCES accounts(id),
  highAccount BLOB NOT NULL REFERENCES accounts(id),
  invite BLOB NOT NULL CHECK (length(invite) > 0),
  sig BLOB NOT NULL CHECK (length(sig) = 4627),
  acceptance BLOB,
  acceptanceSig BLOB CHECK (length(acceptanceSig) = 4627),
  deadline INTEGER NOT NULL CHECK (deadline >= 0),
  state INTEGER NOT NULL CHECK (state IN (1, 2, 3, 4)),
  CHECK (lowAccount < highAccount),
  CHECK ((acceptance IS NULL) = (acceptanceSig IS NULL))
) STRICT;
CREATE UNIQUE INDEX invites_live_pair ON invites(lowAccount, highAccount) WHERE state IN (1, 2);

CREATE TABLE conversations (
  id BLOB PRIMARY KEY CHECK (length(id) = 32),
  lowAccount BLOB NOT NULL REFERENCES accounts(id),
  highAccount BLOB NOT NULL REFERENCES accounts(id),
  epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
  archiveId BLOB NOT NULL CHECK (length(archiveId) = 32),
  manifestDigest BLOB NOT NULL CHECK (length(manifestDigest) = 64),
  memberRev INTEGER NOT NULL CHECK (memberRev BETWEEN 1 AND 4294967295),
  state INTEGER NOT NULL CHECK (state IN (1, 2, 3, 4, 5)),
  generation INTEGER NOT NULL CHECK (generation BETWEEN 0 AND 4294967295),
  cohort BLOB CHECK (length(cohort) = 32),
  deadline INTEGER CHECK (deadline >= 0),
  winner BLOB CHECK (length(winner) = 32),
  highSeq INTEGER NOT NULL CHECK (highSeq >= 0),
  usedBytes INTEGER NOT NULL CHECK (usedBytes BETWEEN 0 AND 268435456),
  UNIQUE (lowAccount, highAccount),
  CHECK (lowAccount < highAccount)
) STRICT;
CREATE INDEX conversations_high_account ON conversations(highAccount);

CREATE TABLE rosters (
  conversationId BLOB NOT NULL REFERENCES conversations(id),
  memberRev INTEGER NOT NULL CHECK (memberRev BETWEEN 1 AND 4294967295),
  lowRevision INTEGER NOT NULL CHECK (lowRevision BETWEEN 1 AND 4294967295),
  lowHead BLOB NOT NULL CHECK (length(lowHead) = 64),
  highRevision INTEGER NOT NULL CHECK (highRevision BETWEEN 1 AND 4294967295),
  highHead BLOB NOT NULL CHECK (length(highHead) = 64),
  PRIMARY KEY (conversationId, memberRev)
) STRICT;

CREATE TABLE archives (
  conversationId BLOB NOT NULL REFERENCES conversations(id),
  archiveId BLOB NOT NULL CHECK (length(archiveId) = 32),
  epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
  sourceManifestDigest BLOB NOT NULL CHECK (length(sourceManifestDigest) = 64),
  memberRev INTEGER NOT NULL CHECK (memberRev BETWEEN 1 AND 4294967295),
  owner BLOB NOT NULL REFERENCES accounts(id),
  state INTEGER NOT NULL CHECK (state IN (1, 2, 3, 4)),
  manifestDigest BLOB NOT NULL CHECK (length(manifestDigest) = 64),
  chain BLOB NOT NULL CHECK (length(chain) = 64),
  rowCount INTEGER NOT NULL CHECK (rowCount BETWEEN 0 AND 8192),
  objectCount INTEGER NOT NULL CHECK (objectCount BETWEEN 0 AND 16384),
  byteCount INTEGER NOT NULL CHECK (byteCount BETWEEN 0 AND 269484032),
  PRIMARY KEY (conversationId, archiveId),
  FOREIGN KEY (conversationId, memberRev) REFERENCES rosters(conversationId, memberRev)
) STRICT;

CREATE TABLE objects (
  conversationId BLOB NOT NULL,
  archiveId BLOB NOT NULL,
  hash BLOB NOT NULL CHECK (length(hash) = 64),
  envelope BLOB NOT NULL CHECK (length(envelope) BETWEEN 1 AND 393216),
  length INTEGER NOT NULL CHECK (length = length(envelope)),
  owner BLOB NOT NULL REFERENCES devices(id),
  sender BLOB NOT NULL REFERENCES devices(id),
  messageId BLOB NOT NULL CHECK (length(messageId) = 32),
  objectId BLOB NOT NULL CHECK (length(objectId) = 32),
  purpose INTEGER NOT NULL CHECK (purpose IN (1, 2)),
  chunkIndex INTEGER NOT NULL CHECK (chunkIndex BETWEEN 0 AND 127),
  state INTEGER NOT NULL CHECK (state IN (1, 2, 3)),
  stageExpiry INTEGER CHECK (stageExpiry >= 0),
  PRIMARY KEY (conversationId, archiveId, hash),
  UNIQUE (conversationId, archiveId, sender, messageId, objectId, purpose, chunkIndex),
  FOREIGN KEY (conversationId, archiveId) REFERENCES archives(conversationId, archiveId)
) STRICT;
CREATE INDEX objects_expiry ON objects(stageExpiry) WHERE stageExpiry IS NOT NULL;

CREATE TABLE rows (
  conversationId BLOB NOT NULL,
  archiveId BLOB NOT NULL,
  seq INTEGER NOT NULL CHECK (seq > 0),
  row BLOB NOT NULL CHECK (length(row) > 0),
  messageId BLOB NOT NULL CHECK (length(messageId) = 32),
  originalAccount BLOB NOT NULL,
  originalDevice BLOB NOT NULL,
  originalRevision INTEGER NOT NULL CHECK (originalRevision BETWEEN 1 AND 4294967295),
  PRIMARY KEY (conversationId, archiveId, seq),
  UNIQUE (conversationId, archiveId, messageId),
  FOREIGN KEY (conversationId, archiveId) REFERENCES archives(conversationId, archiveId),
  FOREIGN KEY (originalDevice, originalAccount) REFERENCES devices(id, accountId),
  FOREIGN KEY (conversationId, originalRevision) REFERENCES rosters(conversationId, memberRev)
) STRICT;

CREATE TABLE refs (
  conversationId BLOB NOT NULL,
  archiveId BLOB NOT NULL,
  seq INTEGER NOT NULL,
  ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 0 AND 128),
  hash BLOB NOT NULL,
  purpose INTEGER NOT NULL CHECK (purpose IN (1, 2)),
  objectId BLOB NOT NULL CHECK (length(objectId) = 32),
  chunkIndex INTEGER NOT NULL CHECK (chunkIndex BETWEEN 0 AND 127),
  chunkCount INTEGER NOT NULL CHECK (chunkCount BETWEEN 1 AND 128 AND chunkIndex < chunkCount),
  PRIMARY KEY (conversationId, archiveId, seq, ordinal),
  FOREIGN KEY (conversationId, archiveId, seq) REFERENCES rows(conversationId, archiveId, seq),
  FOREIGN KEY (conversationId, archiveId, hash) REFERENCES objects(conversationId, archiveId, hash)
) STRICT;

CREATE TABLE candidates (
  resetId BLOB PRIMARY KEY CHECK (length(resetId) = 32),
  cohort BLOB NOT NULL CHECK (length(cohort) = 32),
  conversationId BLOB NOT NULL REFERENCES conversations(id),
  transition BLOB NOT NULL CHECK (length(transition) > 0),
  accountId BLOB NOT NULL REFERENCES accounts(id),
  mode INTEGER NOT NULL CHECK (mode IN (2, 3)),
  offer BLOB NOT NULL CHECK (length(offer) > 0),
  offerSig BLOB NOT NULL CHECK (length(offerSig) = 4627),
  answer BLOB,
  answerSig BLOB CHECK (length(answerSig) = 4627),
  state INTEGER NOT NULL CHECK (state IN (1, 2, 3, 4, 5, 6)),
  attempt INTEGER NOT NULL CHECK (attempt > 0),
  retryAt INTEGER CHECK (retryAt >= 0),
  leaseExpiry INTEGER CHECK (leaseExpiry >= 0),
  readyAt INTEGER CHECK (readyAt >= 0),
  ready BLOB,
  readySig BLOB CHECK (length(readySig) = 4627),
  manifestDigest BLOB CHECK (length(manifestDigest) = 64),
  setDigest BLOB CHECK (length(setDigest) = 64),
  CHECK ((answer IS NULL) = (answerSig IS NULL)),
  CHECK ((ready IS NULL) = (readySig IS NULL))
) STRICT;
CREATE UNIQUE INDEX candidates_live_account ON candidates(cohort, accountId) WHERE state IN (1, 2, 3);

CREATE TABLE deliveries (
  conversationId BLOB NOT NULL,
  archiveId BLOB NOT NULL,
  recipientDevice BLOB NOT NULL REFERENCES devices(id),
  deliveryId BLOB NOT NULL CHECK (length(deliveryId) = 32),
  mode INTEGER NOT NULL CHECK (mode IN (1, 2, 3, 4)),
  delivery BLOB NOT NULL CHECK (length(delivery) > 0),
  memberRev INTEGER NOT NULL CHECK (memberRev BETWEEN 1 AND 4294967295),
  issuer BLOB NOT NULL REFERENCES devices(id),
  PRIMARY KEY (conversationId, archiveId, recipientDevice, deliveryId),
  FOREIGN KEY (conversationId, archiveId) REFERENCES archives(conversationId, archiveId),
  FOREIGN KEY (conversationId, memberRev) REFERENCES rosters(conversationId, memberRev)
) STRICT;
CREATE UNIQUE INDEX deliveries_publication ON deliveries(conversationId, archiveId, recipientDevice) WHERE mode IN (1, 2, 3);

CREATE TABLE decisions (
  cohort BLOB PRIMARY KEY CHECK (length(cohort) = 32),
  conversationId BLOB NOT NULL REFERENCES conversations(id),
  destinationEpoch INTEGER NOT NULL CHECK (destinationEpoch BETWEEN 1 AND 4294967295),
  winner BLOB NOT NULL CHECK (length(winner) = 32),
  transition BLOB NOT NULL CHECK (length(transition) > 0),
  frozenSnapshot BLOB,
  ready BLOB,
  readySig BLOB CHECK (length(readySig) = 4627),
  receipt BLOB NOT NULL CHECK (length(receipt) > 0),
  selectedAt INTEGER NOT NULL CHECK (selectedAt >= 0),
  UNIQUE (conversationId, destinationEpoch),
  CHECK ((ready IS NULL) = (readySig IS NULL))
) STRICT;

CREATE TABLE adoptions (
  conversationId BLOB NOT NULL,
  epoch INTEGER NOT NULL,
  deviceId BLOB NOT NULL REFERENCES devices(id),
  proof BLOB NOT NULL CHECK (length(proof) > 0),
  mac BLOB NOT NULL CHECK (length(mac) = 64),
  PRIMARY KEY (conversationId, epoch, deviceId),
  FOREIGN KEY (conversationId, epoch) REFERENCES decisions(conversationId, destinationEpoch)
) STRICT;

CREATE TABLE operations (
  accountId BLOB NOT NULL,
  deviceId BLOB NOT NULL,
  requestId BLOB NOT NULL CHECK (length(requestId) = 32),
  digest BLOB NOT NULL CHECK (length(digest) = 64),
  op TEXT NOT NULL CHECK (length(op) > 0),
  result BLOB NOT NULL,
  expires INTEGER CHECK (expires >= 0),
  PRIMARY KEY (accountId, deviceId, requestId),
  FOREIGN KEY (deviceId, accountId) REFERENCES devices(id, accountId)
) STRICT;
CREATE INDEX operations_expiry ON operations(expires) WHERE expires IS NOT NULL;

CREATE TABLE throttles (
  bucketKey BLOB NOT NULL CHECK (length(bucketKey) = 32),
  window INTEGER NOT NULL CHECK (window >= 0),
  count INTEGER NOT NULL CHECK (count > 0),
  PRIMARY KEY (bucketKey, window)
) STRICT;
CREATE INDEX throttles_expiry ON throttles(window);
