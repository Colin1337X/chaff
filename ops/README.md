# Chaff operations

Open `https://localhost` for local development. Caddy binds its HTTPS listener and HTTP redirect to the IPv4 and IPv6 loopback interfaces. HTTPS requests go to the Chaff process at `127.0.0.1:8787`.

1. Install the pinned Caddy 2.11.9 release using your normal platform package process.
2. Select Node 26.13.1 and npm 11.20.0. Install the pinned dependencies and run `npm run build`.
3. Validate this example with `caddy validate --config ops/Caddyfile.example --adapter caddyfile`.
4. Run it with `caddy run --config ops/Caddyfile.example --adapter caddyfile`.

Use `CHAFF_ORIGIN=https://localhost`, `CHAFF_RP_ID=localhost`, and `CHAFF_PORT=8787` for the local proxy. Set `CHAFF_DB_PATH` and `CHAFF_GUARD_PATH` to distinct absolute paths in private directories. Set `CHAFF_CSRF_KEY` through a protected secret store to 32 random bytes encoded as unpadded base64url. Initialize a fresh disposable pair with `node scripts/migrate.mjs --init`, then run `npm start`. Run with synthetic accounts and keep the Node listener on loopback.

## Operator prerequisites

Run `npm run test:release` to check pilot evidence. The production example checks `node scripts/release-check.mjs stronger --evidence /etc/chaff/release-evidence.json` before startup. Install the reviewed source, built client, dependencies, and pinned runtime in operator-owned directories the service account cannot write. Keep the evidence package and operator secrets outside served paths. Grant the service account only the access it needs, including read access to the release ledger and its redacted artifacts.

`service.example` uses a dedicated Linux service account and requires a mounted guard volume at `/mnt/chaff-guard`. Configure `CHAFF_PUBLIC_HOST` for Caddy, set the matching HTTPS origin and RP ID for the service, and validate `ops/Caddyfile` before starting ingress. Keep `CHAFF_PORT=8787` in the service environment if you use the supplied proxy configuration. The proxy forwards to loopback with immediate response flushing. Retain no logs with cookies, query strings, filenames or request bodies. If the build enables SHKL, apply the wallet and ledger deployment procedure for the exact origins and artifacts. [SWIFT-PQ transfers](../docs/swift-transfers.md)

Inventory the app and guard databases, WAL and SHM files, staging, proxies, backup locations, snapshots, clones, and operator-managed device copies. Assign incident and revocation contacts before opening ingress. Limit write access to the Chaff service account, restrict backup access to named operators, and keep guard storage separate from the app backup and restore domain.

## Pin the reset admission signer

Stop the service and migrate its app database before provisioning. Create a directory owned by the service user with private permissions outside the served client tree. With `CHAFF_DB_PATH` and `CHAFF_GUARD_PATH` set, run `node scripts/admission-key.mjs /absolute/private/operator-directory` once for the installation.

Set `CHAFF_ADMISSION_PIN_FILE` to the resulting `operator.pin` when running `npm run build`. Give the service the same public pin path and set `CHAFF_ADMISSION_SEED_FILE` to the separate `operator.seed` file. The client bundle contains the verification pin. Keep the signing seed in protected service storage and an access-controlled operator backup separate from the application snapshot. The service compares the build pin, database installation ID, retained pin and derived public key before serving.

An installation with an established pin requires matching key material at startup. Keep the original seed and pin for existing data. A new key for an existing installation requires a reviewed trust migration and access to the original public pin for historical verification. Rotated receipts from before the admission amendment have no attestation, so a current client rejects them for vault installation. Epoch-1 bootstrap receipts retain their original format.

## Stop, upgrade, and recover

1. Close public ingress and stop Chaff. Record the schema version, runtime, and current freeze and guard state. Keep the current guard under its existing storage and account controls.
2. Make a consistent SQLite app backup in an isolated access-controlled quarantine. Rehearse the migration and restore checks in isolation before modifying the serving app. Run the versioned migration with `node scripts/migrate.mjs`.
3. Validate integrity and guard equality with the serving configuration before reopening ingress. A stale application snapshot paired with the current guard must refuse startup. A divergent guard requires isolated authenticated reconciliation under operator control.
4. On disk exhaustion, stop new admissions and check retained space, WAL, expired staging, and free space on the configured app volume. Preserve any frozen source until a verified replacement is published. Record the incident, recovery outcome, and any controlled copies still retained. Database cleanup does not erase already copied ciphertext or unallocated storage.

### Rehearse a restore with synthetic data

Set `CHAFF_TEST_DB_ROOT` to a private fixture directory on the application volume. Set `CHAFF_TEST_RESTORE_GUARD_ROOT` to a private directory on a separate guard volume, and set `CHAFF_TEST_RESTORE_QUARANTINE_ROOT` to a private backup directory outside the served tree. Use the pinned Node runtime and run `node --test --test-name-pattern='S09 operator restore drill' test/integration/crash.test.js`.

The drill stops the fixture before taking each app-only snapshot and inventories its bytes, digest and guard counter. It verifies working clones against the continuously retained guard before binding an isolated loopback listener. The stale, missing and incomplete cases stay offline. The verified frozen copy allows candidate recovery, and the verified published copy serves the winning receipt and ciphertext. Save the inventory from the test output. The fixture removes its generated copies after the drill.

## Evidence ledger

Run `node scripts/release-check.mjs --revision` to identify the source. Run `npm run test:release -- pilot --evidence path/to/ledger.json` for an operator-supplied evidence ledger. It contains `revision` and `results` keyed by the reported gate IDs. Each result includes `status`, `exitCode`, `platform`, `runtime`, `command`, `observed`, `omissions`, `owner`, `date`, and an `artifact` with its relative `path` and lowercase SHA-256 digest in `sha256`. Store reviewed, redacted artifacts close to the ledger. The CLI checks source and artifact digests and rejects missing evidence.

Run `node scripts/release-check.mjs --deployment` against the final installed client build. Record its `sha256` in `results.OPERATOR_ACCEPTANCE.deploymentSha256`. Operator acceptance should identify the public origins, effective service and proxy configuration, installed runtime and dependencies, mounted storage, backup and recovery boundaries, and the live TLS and browser checks. Include the redacted review files as `supportingArtifacts`, using the same relative-path and digest format. Keep the evidence and configuration under operator control throughout startup and upgrades.
