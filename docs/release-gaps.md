# Chaff pilot evidence still needed

## Native WebKit browser coverage

The installed pilot recorded the three pinned engines on Windows and WSL2. Chromium and Firefox passed the device workflow on both hosts. Installed Chrome also passed the Windows Hello cancellation, retry and fresh verification drill with 200% browser zoom. The Windows and WSL2 WebKit 27.2 builds lack native credential creation, assertion and credential JSON APIs. Their supplemental virtual tests used fixture-only option conversion. The Windows build also skipped navigation links in keyboard traversal. `BROWSER_MATRIX` remains partial pending a native WebKit/Safari workflow and keyboard check on a host with platform WebAuthn. [Pilot browser report](release-artifacts/pilot-browser-t16.json)

For any additional authenticator included in the pilot support matrix, record the browser and OS builds, provider selected, UV result, credential device and backup state, and cancellation and retry outcomes. Retain a redacted log excluding PINs, biometric data, credential IDs, raw ceremonies, and recovery material. [Windows passkey choices](https://learn.microsoft.com/en-us/windows/security/identity-protection/passkeys/)

The app requests `attestationType: 'none'` and requires UV. A successful Windows Hello ceremony gives operational evidence for that platform authenticator. A hardware-enforced passkey policy would require reviewing authenticator attestation and trust anchors. [Chaff registration options](../src/server/auth.js) · [WebAuthn attestation](https://www.w3.org/TR/webauthn-3/#enumdef-attestationconveyancepreference)

The physical Windows TPM drill covered process restart and recovery to a new key on the same device. Moving the D18 admission signer to TPM-backed custody on a deployment still requires an operator recovery drill across separate physical devices with the original signer pin. [Physical TPM drill](release-artifacts/windows-tpm-signer-drill.json)

## Deployment copy control

The operator has approved the copy-control drill for the private WSL2 pilot with synthetic data. Repeat the drill before relying on this gate for a deployment with a different host, ingress, identities, or copy policy. [Installed pilot drill](release-evidence.md#installed-pilot-copy-control-drill) · [Operator sign-off](release-artifacts/pilot-copy-control-operator-signoff.json)

1. Inventory the app DB, WAL, SHM and rollback journals, active and retired stages, guard DB and sidecars, signer and pin storage, Caddy buffers or caches, backups, filesystem and VM snapshots, replicas, clones, and operator-managed device copies. Give each class a location, owner, generation or snapshot time, allowed identities, retention limit, and recovery or disposal action. Include automatic jobs and snapshot policy.
2. Demonstrate that the guard lives outside the app backup and rollback domain. Verify that the service identity can use its assigned live stores, the backup identity can use the authorized export path, and ordinary or serving identities cannot serve or download quarantine copies. Record the effective ACLs or equivalent policy and the observed denial tests.
3. Close deployment ingress before the drill. Quarantine old copies, capture the current app and guard state, and verify the exact installation ID, guard counter and digest in isolation. Exercise stale, missing and incomplete restores with the current guard. Keep ingress closed until a verified current copy returns the expected lock or winner and the signed old read/write attempts fail. Include the actual proxy path and its no-cache configuration in the evidence.
4. Record both failure and recovery outcomes, the inventory and disposition of all generated copies, and who controls any remaining copies. Retain the guard and signer under their separate controls. Record the operator, date, source revision, and a SHA-256 digest of the redacted evidence. Reusable SQLite pages and copies outside operator control remain outside the deletion claim.

Record native WebKit results under `BROWSER_MATRIX`. The private pilot copy-control drill is recorded under `CONTROLLED_COPIES` and the Windows Hello reports are recorded under `HARDWARE_PASSKEYS`. [Machine-readable ledger](release-evidence.json) · [Operator restore procedure](../ops/README.md#stop-upgrade-and-recover)
