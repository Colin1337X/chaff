# Chaff release evidence

## Installed synthetic SHKL pilot

On 2026-11-27 (Asia/Seoul), the production candidate ran through Caddy at three separate HTTPS loopback origins. Chaff used a pinned admission signer and its own guard volume. SWIFT used strict ledger mode and an authority with a separate service identity, signing key, and mounted volume on a different physical disk from the ledger. Both services ran on the same Windows and WSL host. [Pilot runbook](synthetic-shkl-pilot.md) · [Pilot report](release-artifacts/synthetic-shkl-pilot-20261127.json)

Two browser devices verified their Chaff conversation, shared a wallet address, and rejected an incorrect network pin. The operator issued 50 synthetic SHKL. The recipient verified a normal 13 SHKL payment and a 7 SHKL payment for which the fault relay withheld the authority's acknowledgement after commit. The ledger returned HTTP 503 until restart. The wallet retried the original packet and the checkpoint stayed at sequence 20. After Chaff rotated the archive to epoch 2, both receipts still verified after service restart and a fresh sign-in. A later authority restart preserved the same checkpoint and strict ledger startup revalidated it. [Pilot report](release-artifacts/synthetic-shkl-pilot-20261127.json)

With ingress closed, the stale Chaff backup and stale ledger pair each refused to start. Current verification copies served the expected archive installation and checkpoint. Copy control recorded 64 filesystem access denials and 27 rejected HTTPS paths. All three HTTPS origins returned `no-store` and omitted `Age`. One verified three-file copy set remains in private quarantine. Stale snapshots, verification clones, and old drill copies were removed. The relay is stopped and the ledger connects directly to the authority. [Copy inventory and dispositions](release-artifacts/synthetic-shkl-pilot-20261127.json)

The installed `stronger` check ran under the Chaff service identity. It recognized the source revision, client build and admission pin and returned HOLD with `SHKL_TRANSFERS`, `CONTROLLED_COPIES`, independent review, operator acceptance, and the other production evidence still open. [Candidate ledger](release-candidate-evidence.json)

## Production candidate and SHKL

On 2026-11-27 (Asia/Seoul), Chaff ran separately from the installed pilot, using synthetic accounts and balances. The wallet handoff accepted a version 2 result only for the verified, still-open archive and staged it for review in the composer. The wallet and Chaff used separate HTTPS origins. Native ledger and wallet code was rebuilt from the staged SWIFT source. Chromium passed the cross-tab storage, payment, wallet-reopen and receipt workflows. A separate fixture promoted the ledger from depth 20 and verified a depth-24 payment after wallet reopen. The native and checkpoint fixture checks also passed, including stale-restore rejection and lost-acknowledgement reconciliation. [Candidate run record](release-artifacts/production-candidate-20261127.json)

The Windows NTFS and WSL2 ext4 Node suites each passed 106 tests, with four optional skips and three outstanding test groups. The default client build matched byte for byte across both systems. Chromium passed T13 and T16 on each system. Windows T16 hit a visibility timeout during a concurrent run and passed on the isolated browser rerun. Caddy and systemd accepted the example configurations in local verification. [Candidate run record](release-artifacts/production-candidate-20261127.json)

A cold WSL2 install from an empty npm cache installed all 35 pinned packages. The production advisory check reported zero vulnerabilities. The production registry signature check verified 30 packages and 22 attestations. The full check could not parse the registry response for the Playwright test package's attestation. Supply-chain disposition remains partial. [Candidate ledger](release-candidate-evidence.json)

The operator restore fixture used WSL2 ext4 for the app and quarantine, and a private tmpfs for the guard. It refused stale and incomplete copies and served the verified frozen and published copies. The per-device staging quota rejected overflow while the peer could still stage. Full-capacity and persistent separate-volume results remain in the historical evidence below. `node scripts/release-check.mjs stronger --evidence docs/release-candidate-evidence.json` returned HOLD. It reported `OPERATOR_PIN` for the default build and `SHKL_TRANSFERS` for the pinned synthetic wallet build. Production needs exact approval for its service and wallet origins, signing and checkpoint custody, installed binaries, recovery procedure, and independent review. [Chaff operations](../ops/README.md#evidence-ledger) · [SWIFT transfer evidence](swift-transfers.md#real-value-release)

## Physical Windows TPM signer-seed drill

On 2026-11-20 (Asia/Seoul), a disposable Windows NTFS fixture used the physical AMD TPM 2.0 to protect a 32-byte Chaff admission seed. Microsoft's Platform Crypto Provider created a non-exportable RSA-2048 key, and the fixture wrapped the seed with OAEP-SHA-256. Chaff loaded the byte-identical seed from a separate unsealing process and published epoch 2 with an ML-DSA-87 admission signature verified against the fixture's pinned public key. [Hardware drill report](release-artifacts/windows-tpm-signer-drill.json) · [Microsoft TPM key protection](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm)

Chaff refused to listen when the runtime seed file was absent. A new Windows provider process unwrapped the seed, and a new Chaff process verified the epoch-2 winner and its ciphertext. The drill then deleted the original wrapping key. A distinct key on the same physical TPM rejected the old wrapped blob. Using independently encrypted operator escrow, the fixture wrapped the recovered seed with the replacement key, verified the epoch-2 winner, and published a fresh epoch-3 admission that verified against the original pin. The fixture removed the temporary TPM keys and synthetic files. [Restart and recovery results](release-artifacts/windows-tpm-signer-drill.json)

This evidence covers process restarts and wrapping-key replacement on one TPM. The private-key operation runs through the TPM provider, and Chaff uses the unwrapped seed for software ML-DSA-87 signing. The release check accepted 10 of 24 gates on Windows NTFS and the installed WSL2 pilot and returned HOLD on both. [Evidence ledger](release-evidence.json)

## Installed pilot browser and device workflows

On 2026-11-20 (Asia/Seoul), the installed synthetic-data pilot at `https://localhost:28443` ran the browser matrix against its Caddy HTTPS ingress. Firefox initially sent `Origin: null` for a relative POST under the page's no-referrer policy and received HTTP 403. The page and worker now use CORS fetch mode for their relative endpoints so the browser sends the pilot origin. Same-origin credentials, failed redirects, the server's Origin and CSRF checks, and the no-referrer policy apply as before. The source manifest audit established that only those two client files changed. [Fetch origin behavior](https://fetch.spec.whatwg.org/#origin-header) · [Pilot browser report](release-artifacts/pilot-browser-t16.json)

Pinned Chromium 159.0.8154.6 and Firefox 159.0 completed the two-account, three-device workflow on both Windows and WSL2. A mixed Chromium and Firefox run compared the full fingerprints in separate browsers. The workflows exercised fresh verification for device welcome and revocation, verified literal messages and attachment bytes, compared real and dummy cover requests, interrupted a durable migration and reused its staged rows after reload, and verified offline adoption. The pilot rejected the revoked device's former session with HTTP 401 and the affected archive stayed frozen. Both supported engines exercised keyboard navigation at 320 and 1280 CSS pixels, reduced motion, dialog focus and 200% reflow. [Pilot browser report](release-artifacts/pilot-browser-t16.json)

The expired-lease case waited for the installed pilot's actual migration lease to expire. Fresh verification authorized resume, and the recovered worker read back its existing stage and published. A keyboard-only mixed-engine check also completed registration, full fingerprint comparison, invitation, archive verification, and message composition at 320 and 1280 CSS pixels. [Pilot browser report](release-artifacts/pilot-browser-t16.json)

The operator used native Windows Hello on installed Chrome 157. The server accepted registration and a retry after the canceled first sign-in prompt. The fresh verification set an active UV window on the signed-in session, and the browser showed 200% zoom. The Playwright WebKit 27.2 builds on Windows and WSL2 lacked the native credential JSON APIs, so their supplemental workflows used fixture-only conversion and virtual credentials. The Windows WebKit build skipped navigation links in keyboard traversal. Native WebKit/Safari evidence remains open. [Pilot browser report](release-artifacts/pilot-browser-t16.json) · [Playwright browser scope](https://playwright.dev/docs/browsers)

The Windows host's TPM Base Services sent a read-only capability command to the physical AMD TPM and received family 2.0. WSL2 exposed no TPM device node. The accessible pilot host has no Mac hardware. A compatible Mac can probe Secure Enclave availability through CryptoKit and exercise Safari's native passkey flow locally. [Pilot hardware probe](release-artifacts/pilot-browser-t16.json) · [Windows TPM Base Services](https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsip_submit_command) · [Apple Secure Enclave](https://developer.apple.com/documentation/cryptokit/secureenclave)

The Windows NTFS and installed WSL2 release checks accepted 10 of 24 gates. The ledger verified 15 artifact hashes and credited `T16`. The release remains on HOLD with 14 gates open, including `BROWSER_MATRIX`. [Evidence ledger](release-evidence.json)

## Installed pilot copy-control drill

On 2026-11-20 (Asia/Seoul), Chaff ran with synthetic data at `https://localhost:28443` on the operator's Windows and Ubuntu WSL2 host. The app, Caddy, and guard mount run under systemd. The app database and backups live inside the WSL ext4 disk on C:. The guard and live signer are on a separate ext4 volume backed by F:. The signer escrow is outside both the app's restore path and the guard image. Windows HTTPS verification passed using the pilot CA, and both the Windows and WSL listeners were limited to loopback. [Installed pilot report](release-artifacts/pilot-copy-control.json)

The deployment passed 26 access denials and five refused restores with ingress closed. The verified frozen copy rejected signed old reads and writes with HTTP 423. The verified published copy returned the winning receipt, deliveries, and ciphertext through Caddy and rejected the same old requests with HTTP 409. The installed app returned the same winner after a guard-volume remount and service restart. Three temporary snapshots and six working clones were removed. One current verified app-only snapshot remains in operator quarantine. [Inventory, access tests, and restore results](release-artifacts/pilot-copy-control.json)

The deployment operator approved the report for this private synthetic-data installation. The ledger verifies 14 artifact hashes and marks `CONTROLLED_COPIES` passed. Release checks on Windows NTFS and the installed WSL2 deployment accepted 9 of 24 gates. Both returned pilot HOLD with 15 gaps. [Operator sign-off](release-artifacts/pilot-copy-control-operator-signoff.json) · [Evidence ledger](release-evidence.json)

The enabled app and proxy units start with Ubuntu WSL2. A Windows-side process holds the distro open for the current login. In a later Windows session, start Ubuntu WSL2 and keep the session open while using the pilot. The site uses a private CA scoped to this pilot. [WSL systemd service lifetime](https://learn.microsoft.com/en-us/windows/wsl/systemd)

## WSL2 deployment copy control and swtpm

The 2026-11-19 (Asia/Seoul) rehearsal ran the production Chaff entry point on WSL2 ext4, behind the deployment Caddy reverse-proxy stanza with fixture-only TLS and loopback ingress. The service, proxy, backup, restore, ordinary user, and signer operator used distinct Linux identities. The app and backup used the WSL ext4 filesystem. The live guard used a separately mounted ext4 device, and the runtime signer seed used a service-owned tmpfs. The app-only export reached quarantine. The service, proxy, and ordinary identity could not read quarantined copies, and the backup and restore identities could not read the live guard. [Redacted rehearsal report](release-artifacts/deployment-copy-control-wsl-swtpm.json)

Three snapshots matched the live installation ID, guard counter, and digest at their respective capture points. Five stale, missing, or incomplete restore cases failed both migration and service startup while ingress was closed. The verified frozen restore rejected signed old reads and writes with HTTP 423. The verified published restore returned the same epoch-2 receipt, deliveries, and ciphertext and rejected the signed old requests with HTTP 409. Caddy forwarded 51 API responses with `Cache-Control: no-store` and no `Age` header. All ten copy-path probes returned HTTP 400. The fixture removed its snapshots, clones, temporary signer material, and guard image at exit. [Copy inventory and restore checks](release-artifacts/deployment-copy-control-wsl-swtpm.json)

swtpm 0.10.1 unsealed the 32-byte ML-DSA-87 signer seed after restart. A replacement simulator rejected the original sealed object. The test operator restored the same seed from separately controlled escrow, resealed it, and verified the original pinned key and winning archive through Caddy. The T04 account lifecycle also passed all ten tests with nine swtpm-generated ES256 assertions for its primary credential. Chaff accepted registration, sign-in, and fresh verification and rejected missing UV and an invalid origin. The harness supplied the UV flags and used `none` attestation, so this covers server-side verification with simulator signatures. [Rehearsal report](release-artifacts/deployment-copy-control-wsl-swtpm.json) · [TPM2-TSS simulator transport](https://github.com/tpm2-software/tpm2-tss/blob/4.1.3/doc/tcti.md) · [TPM2 signing](https://github.com/tpm2-software/tpm2-tools/blob/5.7/man/tpm2_sign.1.md)

The ledger verified 12 artifact hashes. The release check accepted 8 of 24 gates on Windows NTFS and WSL2 ext4. Both exited 1 with pilot HOLD and the same 16 outstanding IDs. `CONTROLLED_COPIES` remains partial until the deployment operator inventories the actual deployment, repeats the drill on its configured infrastructure, and signs off. [Evidence ledger](release-evidence.json) · [Deployment evidence still needed](release-gaps.md#deployment-copy-control)

## Windows Hello server-side verification

On 2026-11-19 (Asia/Seoul), Chaff accepted registration and sign-in with a local Windows Hello passkey on manifest `e549f7724223289e717a0a546a4fdeea0bfbb4d5ae4fbe160a681a6b2eae6040`. Both responses were HTTP 200 and required user verification. The browser and server recorded a platform credential with internal transport, single-device state, and backup state false.

The initial harness did not display the fresh-verification button after sign-in. The retry placed it outside the app's render root and used a copy of the synthetic SQLite fixture with a disposable password. The relying-party ID and registered credential were retained. Both retry prompts used Windows Hello as confirmed by the device operator. Chaff matched both assertions to the original registered credential. The separate `auth/verify` response was HTTP 200 with the authenticator data UV flag set. The same signed-in session moved from no fresh verification to a 300-second UV window. The server used its existing `none` attestation policy. [Redacted drill report](release-artifacts/windows-hello-drill.json)

The updated ledger marks `HARDWARE_PASSKEYS` passed and verifies 11 artifact hashes. The pilot release check accepted 8 of 24 gates on Windows NTFS and WSL2 ext4. Both checks exited 1 with pilot HOLD and the same 16 remaining IDs. Cross-engine and full T16 workflows, deployment copy control, supply-chain disposition and independent review still require evidence. [Evidence ledger](release-evidence.json)

## Pilot ledger assembly and check

Assembled on 2026-11-19 (Asia/Seoul) for manifest `e549f7724223289e717a0a546a4fdeea0bfbb4d5ae4fbe160a681a6b2eae6040`. The machine-readable ledger covers all 24 pilot gate IDs, with 7 complete, 16 partial, and 1 open. Each omitted case is recorded under its gate. Hash verification passed for all 10 referenced artifacts, including supporting logs. The run manifest preserves the exact tested revisions and documents which test and documentation files changed after the earlier fault and capacity runs. Both pinned Chromium suites were rerun on the current manifest with virtual passkeys and passed two workflows each. [Pilot evidence ledger](release-evidence.json) · [Run and artifact manifest](release-artifacts/run-manifest.json)

`npm run test:release` read the populated ledger on Windows NTFS and WSL2 ext4. It accepted T01, T04, T10, T15, NTFS, EXT4, and CADDY_FREEZE on both and exited 1 with pilot HOLD. The outstanding IDs are T02, T03, T05–T09, T11–T14, T16, BROWSER_MATRIX, HARDWARE_PASSKEYS, CONTROLLED_COPIES, SUPPLY_CHAIN, and A01. The local results remain available for the independent and operator review. [Remaining passkey and copy-control evidence](release-gaps.md)

## S09 stage faults and operator restore drill

Recorded on 2026-11-19 (Asia/Seoul) with Node 26.13.1 on source manifest `e371ca96a3fd42ec3c03022e1659d342dbcc6652cae92bd1546466ca07cbd6d5`. Both Windows NTFS and WSL2 ext4 passed 30 injected process exits per filesystem. The fault hook ran only inside disposable test workers around SQLite statements and commit. [Fault and restore tests](../test/integration/crash.test.js)

| New T10 coverage | Observed after process exit and restart |
|---|---|
| 18 stage-write exits | Ordinary and recovery uploads were interrupted before the insert and on both sides of commit. Recovery rows, delivery sets, and Ready also had an interruption during their multi-statement write. Uncommitted state rolled back. Committed writes survived and authenticated retries kept the same inventory. An interrupted stage left the source frozen, and durable Ready could publish one complete winner. |
| 12 cleanup exits | Each retired-reference, object, delivery and abandoned-row deletion ran with a crash before and after commit. Expired upload removal and startup retirement of an abandoned candidate also ran on both sides of commit. Restart resumed collection, preserved the winning receipt and ciphertext, and retained retired source row metadata. The peer candidate could still read a frozen source after abandoned-stage cleanup. |

The operator stopped each disposable service before taking app-only snapshots into a private quarantine, tracked six verification clones, and retained the guard and signer separately. Windows kept the app on E: (physical disk 0) and the guard on F: (physical disk 1). The WSL2 app used its ext4 root backed by C:. A dedicated ext4 loop volume backed by a fresh scratch image on E: carried the guard. The quarantine inventory contained exactly three app snapshots. Their guard counters were 1 before freeze, 2 when frozen, and 3 after publication. Snapshot sizes were 532,480, 540,672, and 671,744 bytes on each platform. Their digests stayed unchanged during verification.

A held read transaction prevented `wal_checkpoint(TRUNCATE)` from finishing on each filesystem. SQLite reported `busy=1`, with 126 of 139 frames checkpointed. The checkpoint succeeded after the reader and service stopped. The migration CLI and service startup rejected an older open copy, an older frozen copy, a missing guard, a missing app, and a matched snapshot with a missing referenced object. The retained guard counter and digest were unchanged after the refusals. Before starting isolated loopback verification, the operator checked guard equality. The matching frozen copy denied ordinary signed read and write tickets and allowed recovery reads by the candidate owner. The matching published copy returned the same receipt and a ciphertext object both participants could decrypt. The fixture removed its generated files afterward. [Restore procedure](../ops/README.md#rehearse-a-restore-with-synthetic-data)

The regular Node suite passed 100 tests per filesystem. Three standalone capacity presets were skipped in that suite. The separate Linux tmpfs preset passed with real `ENOSPC` and a successful retry. The build, two Chromium workflows per platform with virtual passkeys, and Caddy 2.11.9 validation also passed. Windows ran the Node suite serially. The Node log SHA-256 is `06ea520a2926277796a74b3ad8e49c89b4c22350ebeb6af63cdf31f7e67d7142` for NTFS and `d00a399adfc3f63e71d0138a841db6d80ff203dd5dcdd82c4c644ac4694c4846` for ext4.

After retiring the T10 placeholder, the final manifest `e549f7724223289e717a0a546a4fdeea0bfbb4d5ae4fbe160a681a6b2eae6040` passed 14 scaffold tests on each platform with three remaining TODOs. `npm run test:release` exited 1 with pilot HOLD on both filesystems because the approved evidence ledger was missing.

These were local operator-controlled rehearsals with synthetic accounts and isolated listeners. Deployment evidence still needs the production service and backup identities, protected guard storage, and inventory of actual proxy, backup, snapshot and device copies. Hardware passkey evidence remains open.

## S09 NTFS publication fix and rerun

On 2026-11-19 (Asia/Seoul), the Windows NTFS full-capacity test passed through publication, cleanup and restart in 1 h 18 min 23 s. WSL2 ext4 passed the same workload. Both used Node 26.13.1 and source manifest `900d0cee77d80c26ca68a3f6fc5f5fec03cb517866581bdcd57f8af48295cf54`.

The HTTP handler used to wait for the SQLite session lookup before reading the request body. A lookup delayed by 10.5 s reproduced the original `400 INVALID` on a complete signed `reset/status` request. The handler now starts the bounded body read at ingress, checks authorization before decoding, and cancels the reader on early exit. The same delayed-lookup test passed on both filesystems with the fix. A separate Windows probe sent only part of a signed body. It received `400 INVALID` after 10.019 s and the next complete request succeeded. During full-capacity publication the Windows session lookup reached 23.573 s and the signed status poll succeeded. [HTTP handler](../src/server/auth.js) · [Transport regression](../test/integration/transport.test.js)

Both contenders on each filesystem independently staged and read back 4,106 objects apiece. Both Ready submissions returned 200 and the service published exactly one winner. Both participants opened the winning root. Cleanup removed 8,212 retired objects per fixture and made their SQLite pages reusable. After a clean stop and restart, the test checked the same winning receipt, all 268,435,456 bytes and 4,106 retained objects, and decrypted a retained object with the winning root.

| Post-fill measurement | Windows NTFS | WSL2 ext4 |
|---|---:|---:|
| Service measurement window | 66 min 30 s | 18 min 11 s |
| Service event-loop p95 (100 ms target) | 32.36 ms | 20.69 ms |
| Peak pending DB calls (128 limit) | 3 | 3 |
| Longest session lookup | 23.573 s | 4.172 s |
| Sampled peak RSS | 262.98 MiB | 350.76 MiB |
| Post-GC main-thread heap, empty → full → cleaned | 14.08 → 13.61 → 13.71 MiB | 13.84 → 13.32 → 13.35 MiB |
| Service CPU, user / system | 188.97 / 2,224.19 s | 229.61 / 476.30 s |
| Final SQLite app, WAL and SHM, including reusable pages | 801.27 MiB | 802.73 MiB |
| Cleanup time from publication checkpoint | 181 s | 131 s |
| Largest encoded page / object per contender | 251,753 / 65,770 bytes | 251,753 / 65,770 bytes |
| Concurrent native SHA-512 digests | 128,748 | 37,412 |

The capacity command exited 0 with four passes on each platform. The separate Linux tmpfs case also exited 0 after real `ENOSPC`. The build, 80 regular Node tests, both Chromium workflows with virtual authenticators, and Caddy 2.11.9 configuration validation passed per platform. The Windows Node regression ran serially to reduce disk contention. After retiring the local T15 placeholder, manifest `8258556da4af74458f80b82bae09995678a34ee510ca25e3abd8f9b3e35eaa02` passed 14 scaffold tests with four remaining TODOs on each platform. The release check exited 1 with pilot HOLD and reported the missing approved evidence ledger. Deployment and hardware checks are still due.

Raw measurement SHA-256 is `a81fca69dc7bd8e27e240ea8c74a65c7bcaea78185e855a7feb0dae97c6fb0a0` for Windows NTFS and `6fcf29301bfe4ee9d2f1fc427d6bae738a6b6b23ea94387a0d098d58f7dac2ad` for WSL2 ext4.

## S09 full-capacity checks

Run `node --test test/integration/capacity.test.js` with Node 26.13.1, `CHAFF_TEST_FULL_CAPACITY=1` and `CHAFF_TEST_DB_ROOT` pointing to a private test directory on the target volume. The volume needs at least 25% free space for the service to admit uploads. Set `CHAFF_TEST_CAPACITY_REPORT` to a new file to collect JSON Lines samples with UTC timestamps. The full workload has a two-hour harness timeout and reports service measurements at staging and readback checkpoints.

The workload fills the archive through the signed upload and append APIs. Two independent device sessions then use the client migration code to stage and verify durable candidate archives. Two native SHA-512 jobs run throughout the measurement window. A paused HTTP reader shares the service with an active peer. After election, the peer reads and decrypts the winner while the service retires the source and losing stage. A restart checks the retained archive quota. The event-loop sampler runs in the service process at 20 ms resolution. The client measurements record the largest encoded page and object each migration processes. The harness extends the synthetic sessions for the duration of the run.

The OS exhaustion test requires a fresh private Linux `tmpfs` of 64 MiB or less. Point both `CHAFF_TEST_DB_ROOT` and `CHAFF_TEST_ENOSPC_DIR` to that mount and run `node --test --test-name-pattern='T15 real OS exhaustion' test/integration/capacity.test.js`. The test fills and releases its own file inside the mount. The SQLite page-limit test runs independently on the regular fixture volume.

Both Windows NTFS and WSL2 ext4 admitted 128 of 256 simultaneous DB mailbox requests, rejected the excess as BUSY, and served a signed quota request afterward. Both returned `LIMIT` on SQLite page exhaustion, kept the original archive frozen and accepted the chunk after restart without the page cap. The 9 MiB device staging probe admitted 143 chunks totaling 9,405,110 encoded bytes on each filesystem. The next 65,770-byte chunk returned HTTP 413 `LIMIT`, and the peer could still stage a chunk.

The 32 MiB `tmpfs` returned operating-system `ENOSPC` after the filler wrote 32,468,992 bytes. An authenticated candidate upload returned HTTP 413 `LIMIT`. After removing the filler, the signed test confirmed that the source stayed frozen, the rejected slot was absent, and a retry filled the slot. The real OS exhaustion result is from Linux `tmpfs`.

### WSL2 ext4 result

The full test passed on 2026-11-19 (Asia/Seoul) in 18 min 57 s on source manifest `7d25ee773b50866d5ffcf6f9ce5b3bd8cdbc5678a4f31b4b0cbde1b69ddce1d3`. Ubuntu 26.04 ran on WSL2 kernel 6.6.87.2 with six logical CPUs and 15.2 GiB guest RAM on an AMD Ryzen 5 9600X Windows 11 Pro host. The Windows NTFS workload ran concurrently on a separate physical disk. The archive held exactly 268,435,456 encoded bytes across 32 messages and 4,106 objects. The next signed upload returned HTTP 413 `LIMIT`.

Both candidates staged and read back all 4,106 objects. Both Ready commands succeeded and the service published one winner. Both members opened the new root and the source root failed authentication against the winning ciphertext. The peer made 609 verified reads as cleanup retired 8,212 ciphertext objects in 131 s. Restart preserved the 256 MiB winner. Cleanup released 132,853 SQLite pages for reuse within the database file.

| Measured after filling the archive | Ext4 result |
|---|---|
| Service event-loop p95 over 16 min 58 s | 20.74 ms against the 100 ms target |
| Service DB mailbox | 3 peak pending requests, 0 at end |
| Service CPU | 223.77 s user, 400.18 s system |
| Service RSS | 363.42 MiB sampled peak, 312.58 MiB after cleanup |
| Service main-thread heap after GC | 13.84 MiB initially, 13.22 MiB at capacity, 13.29 MiB after cleanup |
| SQLite app, WAL and SHM at final sample | 803.13 MiB combined, including reusable pages |
| Largest encoded page and object per contender | 251,753 bytes and 65,770 bytes |
| Concurrent native SHA-512 workload | 34,709 digests |

The earlier ext4 run passed in 20 min 28 s with the same p95 and queue high-water mark. SHA-256 of the raw measurements is `94df838840ea4d902e3f4af2eedaca696127bcece68631e41ea2c44397f2755a` for the revised harness and `7fd10fbb6b1dcf1caf431cdf0c3719e1c913fd763181552692db3726b93c50dc` for the first run.

### Windows NTFS result

Windows 11 Pro build 26200 used the WDC WD20EARZ SATA hard disk. The initial run reached 256 MiB and rejected the next valid upload. Both competing devices staged at least 2,048 objects apiece before the original 50-minute harness timeout. The command exited 1. The first raw measurements have SHA-256 `cbe4f2c3afb3857d2704e86886e603440e4de12919802cc4090228a373e4d1b2`.

The rerun on `7d25ee773b50866d5ffcf6f9ce5b3bd8cdbc5678a4f31b4b0cbde1b69ddce1d3` used the two-hour harness. It filled the archive in 11 min 44 s, rejected the next upload, and independently staged and read back all 4,106 objects for each contender. At least one Ready submission succeeded. A signed `reset/status` poll then returned HTTP 400 `INVALID`, ending the full test after 1 h 14 min 30 s. The command exited 1 with three passing cases. Publication, retired-object cleanup and restart checks for the full NTFS archive remain unverified.

| Measured after filling the archive | NTFS result at the last readback checkpoint |
|---|---|
| Service event-loop p95 over 62 min 12 s | 32.33 ms against the 100 ms target |
| Service DB mailbox | 3 peak pending requests, 1 pending at checkpoint |
| Service CPU | 177.83 s user, 2,127.99 s system |
| Service RSS | 257.63 MiB sampled peak |
| Service main-thread heap after GC | 14.07 MiB initially, 13.50 MiB at capacity |
| SQLite app, WAL and SHM after both candidates verified | 794.47 MiB combined |
| Largest encoded page and object per contender | 251,753 bytes and 65,770 bytes |

A separate Windows probe delayed one session lookup by 11 seconds in a synthetic fixture. A valid signed `reset/status` returned the same `400 INVALID` in 11.018 s and the next request returned 200. Session lookup precedes body reading, so waiting for the DB worker can consume the 10-second body deadline. Reset election scans candidate archives on that worker. The precise origin of the full run's 400 remains unconfirmed. [Authentication and body deadline](../src/server/auth.js) · [Candidate validation and election](../src/server/epoch-state.js)

The rerun raw measurements have SHA-256 `bb1ca739d986f8c51d30f4ca87a1799080820a5ea076f5b2b706ee1d3cee4b5d`. The [subsequent fix and rerun](#s09-ntfs-publication-fix-and-rerun) closed the local T15 gap.

### Regression and release gate

Both filesystems built the same `main-D4NQHOW3.js` and `crypto-worker-ASIRIHMU.js` assets. The regular Node regression passed 79 tests per filesystem with three opt-in capacity skips and five release-matrix TODOs. Ext4 used `npm test`. Windows used `node --test --test-concurrency=1 test/unit test/integration test/scaffold` to reduce contention on the mechanical fixture disk. Playwright passed both Chromium workflows per platform with virtual authenticators. Caddy 2.11.9 validated `ops/Caddyfile` with a synthetic `CHAFF_PUBLIC_HOST`. `npm run test:release` exited 1 with pilot HOLD and the missing approved evidence ledger.

The first regression run exposed a blocked Fetch port from the Windows ephemeral range and delayed Caddy startup while the disk was busy. The test listeners now select unprivileged high ports. The proxy probe allows more time for startup and reports the last Caddy log lines on failure. The regression reruns passed with those fixture changes.

## Pinned operator admission and offline adoption

Recorded on 2026-11-19 (Asia/Seoul) for source manifest `0317d3c9f2923a2b4f237240d140c077092a9c325a40ad4d92affcd6112f7e70`. Node 26.13.1 and npm 11.20.0 ran the development checks. Windows used NTFS with Chrome 157.0.8103.52. Ubuntu 26.04 in WSL2 used ext4 with Chrome for Testing 158.0.8127.18. The dependency lockfile is unchanged.

| Check | Result |
|---|---|
| `npm run build` | Exit 0 on both filesystems. The default build emitted `main-D4NQHOW3.js` and `crypto-worker-ASIRIHMU.js`. The HTTPS browser fixture compiled a separate worker with its synthetic installation pin. |
| `npm test` | Exit 0 on both filesystems. 79 passes, 0 failures, 0 skips and five full-matrix TODOs per platform. |
| `npm run test:e2e` | Exit 0 on both platforms. Two browser tests passed per platform with virtual authenticators. |
| Operator provisioning smoke | A disposable ext4 guard pair initialized, provisioned once, built with the public pin and passed guarded app startup, including with a read-only seed file. A second provision returned CONFLICT. The seed path returned HTTP 400 through the static allowlist. |
| `npm run test:release` | Exit 1. Pilot HOLD with the required evidence ledger items listed. |

The browser scenario exercised a normal acceptance and its confirmation MACs, followed by emergency publication while another device was offline. The returning device started at epoch 1 and verified the signed lineage through epoch 3. The test changed the epoch-2 operator signature before the first attempt. The transcript stayed closed and the service recorded no new adoption. With authentic lineage restored, the device installed the rotated root, recorded adoption and saved the original verified attachment bytes. The initial browser run exposed a vault rule that allowed only message-envelope deletion. The final vault transaction can retire a verified winner's job and pending offer alongside root installation.

Unit and integration tests rejected an expired acceptance, changed installation ID, wrong signing key, substituted offer or answer, altered signature and Ready with an unrelated admission digest. Startup rejected a missing private seed, a changed installation pin and a mismatched seed. The signed receipt permits selection after the offer expires when the recorded admission preceded expiry.

The implementation retains the original epoch-1 bootstrap wire format. Legacy rotated receipts remain ineligible for adoption. The operator must provision matching build and service key material for each installation. An existing installation's key change requires a separate trust migration. Full capacity, hardware passkeys, stage-fault coverage and deployment restore evidence remain pilot gates.

## Continuation recovery and operational checks

Recorded on 2026-11-19 (Asia/Seoul). Source manifest SHA-256 `f61b3d4399ecd3970b84fb90d48ff7ea3729b317b19c293ca69c3e55db8e61a4`. The lockfile digest stayed `c456bf18d05d9c499c1b0e4f8dd196bec42e1e26b88c7b75df92a001c5e71d7c`. Both runners used Node 26.13.1 and npm 11.20.0.

| Check | Observed result |
|---|---|
| `npm run build` | Exit 0 on Windows NTFS and Ubuntu 26.04 WSL2 ext4. Both emitted `main-DH6TG6TW.js` and `crypto-worker-MMA4JELT.js`. |
| `npm test` | Exit 0 on both filesystems. 77 passed, 0 failed, 0 skipped and 5 release-matrix TODOs on each. Caddy 2.11.9 and Chromium were enabled on both runs. |
| `npm run test:e2e` | Exit 0 on both platforms. Two tests passed in Chrome 157.0.8103.52 on Windows and Chrome for Testing 158.0.8127.18 on WSL2. They cover the virtual-passkey and same-epoch welcome workflow and a two-tab cover test using a controlled timer and native storage. |
| `npm run test:release` | Exit 1. The pilot gate reported HOLD and named the required items missing from the approved evidence ledger. |
| T07 and T08/T12 | Used isolated disk fixtures to advance lease expiry. Normal replacement kept the same archive locked until fresh peer acceptance. Emergency resume required the original device. A replacement invalidated the old recovery ticket, and the peer's live candidate retained access. |
| T10 | Abrupt process interruption before guard commit kept the source open. Interruption after guard commit and before app commit caused startup refusal. Interruption after app commit preserved the freeze. The publication probe verified absence of a partial winner before commit and complete deliveries for both participants after commit. |
| T11 | With Caddy actually running over synthetic loopback HTTPS, an invalid signature left the held read intact. The authenticated freeze closed the held and queued HTTP reads and both WebSockets. SQLite still reported the old open state at both upstream response closures. The final closure preceded the freeze acknowledgement by 87 ms on NTFS and 82 ms on ext4 in these runs. Old GET commands returned 423 after the freeze. |
| T13 | A controlled timer exercised three-conversation rotation, background and backpressure suspension, cross-tab exclusivity and persistence of a full 512 KiB rolling budget across owner changes. |
| T15 | A test-child `max_page_count` cap forced SQLite to return storage exhaustion during a staged 64 KiB chunk. The service returned LIMIT, the staged slot stayed absent and the source stayed locked. The same signed upload succeeded after restart without the test cap. The mailbox probe admitted 128 of 256 calls. [SQLite result codes](https://sqlite.org/rescode.html#full) · [SQLite page cap](https://sqlite.org/pragma.html#pragma_max_page_count) |

The Caddy fixture exercised application-side response and WebSocket cancellation before freeze. Measurements end at upstream closure and freeze acknowledgement. The first Windows run exposed a cleanup ordering bug because Caddy held the temporary working directory open. The final harness stops the proxy before database cleanup and binds it explicitly to loopback. The Windows archive matched the upstream SHA-256 `ad93112d335ee687100c4c9f11bced16ca590377976b7fe7883882b9e797e472`. The Linux archive used the verified hash in the prior evidence. [Caddy 2.11.9 release](https://github.com/caddyserver/caddy/releases/tag/v2.11.9)

The remaining pilot gates include full-size archive testing, sustained capacity and OS disk-exhaustion measurements, the remaining fault points for individual stage writes and cleanup, physical passkeys, and deployment copy control. Rotated-epoch client adoption still requires the B09 trust decision. The new proposal specifies signed admission records under a pinned operator key.

## S03 to S09 implementation evidence

Recorded by Sol on 2026-11-18–19 (Asia/Seoul). The source manifest digest was `3b3fc61a94786911ed820fc56b2da35b207212797fc77f8d811d25e98ba27ae0`. The Git baseline tracks only the license. The digest includes application, migrations, tests, tooling and operations files. The lockfile SHA-256 stayed `c456bf18d05d9c499c1b0e4f8dd196bec42e1e26b88c7b75df92a001c5e71d7c`. Both platforms used Node 26.13.1 and npm 11.20.0.

| Command | Platform | Exit and observation |
|---|---|---|
| `npm ci --ignore-scripts --no-audit --no-fund --cache <empty-cache> --fetch-retries=0 --fetch-timeout=15000` | Windows x64 NTFS and Ubuntu 26.04 WSL2 ext4 | 0 on each. Fresh package directories and empty caches installed 35 packages per platform. |
| `npm ls --all`, `npm audit --json --fetch-retries=0 --fetch-timeout=15000`, `npm audit signatures --fetch-retries=0 --fetch-timeout=15000` | Windows x64 | 0 for each. Zero listed advisories, 35 verified registry signatures and 27 verified attestations. Complete transitive license and lifecycle disposition is pending. |
| `npm run build` | NTFS and ext4 | 0 on each. Both emitted `main-DH6TG6TW.js` and `crypto-worker-YIGFT5GQ.js`. Build checks excluded test and server inputs from the browser graph. |
| `npm test` | NTFS and ext4 | 0 on each. 65 passes, 0 failures, 0 skips and five full-matrix TODOs per platform. Disk-backed tests used private fixture directories. |
| `npm run test:e2e` | Chrome 157.0.8103.52 on Windows and Chrome for Testing 158.0.8127.18 on WSL2 | 0 on each. One HTTPS workflow passed per platform with two accounts and three isolated browser contexts using virtual user-verifying authenticators. |
| `caddy validate --config ops/Caddyfile --adapter caddyfile` | Caddy 2.11.9 Linux x64 in WSL2 | 0. Valid configuration with `CHAFF_PUBLIC_HOST=chaff.example.invalid`. The distribution archive matched SHA-256 `5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb`. |
| `npm run test:release` | Windows x64 NTFS | 1. The pilot gate reported HOLD and listed required evidence IDs. This narrative records development results. The complete machine-readable evidence ledger and its artifacts are pending. |

The HTTPS flow exercised account creation, passkey login, user verification for approval, mutual genesis pinning and invitation, verified literal markup and attachment download, same-epoch welcome for a third device, and vault lock and unlock. The recorded PUT and APPEND endpoints and request-body lengths matched between the real text and dummy cell. The reader presented two real records. The dummy produced no transcript entry. The test checked a 320 CSS-pixel viewport and keyboard focus. Complete keyboard-only, zoom, reduced-motion, hardware passkey and cross-engine evidence remains due.

T10 force-terminated the service after the freeze acknowledgement. Startup on the same fixture recovered the locked state. A consistent app-only backup taken before freeze refused startup with the current guard and preserved both ledger rows. T11 observed a real WebSocket hint on both authorized subscriptions, closed both on freeze and rejected old signed PUT, APPEND and GET requests. The direct service probe leaves the real Caddy buffering boundary unmeasured.

The T15 mailbox smoke test admitted 128 of 256 simultaneous calls and rejected the remainder as BUSY on each platform. A signed quota request succeeded afterwards. The bursts took 19 ms on NTFS and 45 ms on ext4. RSS rose by about 1.30 MiB and 0.25 MiB respectively during the short sample. The latency values were below the measurement resolution. A filled 256 MiB archive, two full-size migrations, real disk exhaustion and sustained CPU, RSS and event-loop measurement remain due.

Initial runs caught the append codec mismatch, stale signed-write replay after freeze, an ext4 shutdown acknowledgement race, and missing fresh user verification in the device approval UI. All were corrected and rerun. An initial crash harness inherited a Node flag incompatible with a file-based worker. The revised file-based harness passed. Early Chrome runs also exposed a status-locator ambiguity and a synthetic credential counter mismatch. The final checks target the persistent action status and synchronize the test credential counter.

The guard and stale-backup cases used disposable stores on one volume per platform. The pilot still requires a separately managed guard, controlled-copy inventory, proxy-buffer measurements and the full crash/load matrix. Offline adoption fails closed pending the B09 admission-time decision. Complete candidate replacement and migration-resumption workflows remain open. The local tests used synthetic data throughout.

## Historical static preview evidence

Measured on 2026-11-18 (Asia/Seoul). The application baseline covers 35 files in `E:/proj/chaff`. Git HEAD was `686c69bd83de49ca0aeb5154cce976a857bc3a38` and tracked only `LICENSE.MD`. The aggregate SHA-256 before corrections was `a7f20a2d240c3c33d7d5f2fcf020780cfed3c3a5aefff59a4ab3786ba18a3f8c`. The reviewed result was `44a7cb899b989e6e687605719bb2a7e35e1adf8120fe3d921295b0f20aa580dc`. The commands below identify the content independently of Git.

```python
from pathlib import Path
from hashlib import sha256
files = sorted([Path(s) for s in ['.gitignore','.node-version','LICENSE.MD','package.json','package-lock.json']] + [p for d in ['ops','scripts','src','test'] for p in Path(d).rglob('*') if p.is_file()],key=lambda p:p.as_posix())
manifest = ''.join(sha256(p.read_bytes()).hexdigest()+'  '+p.as_posix()+'\n' for p in files)
print(len(files), sha256(manifest.encode()).hexdigest())
for p in sorted(Path('dist/client').rglob('*')):
 if p.is_file(): print(sha256(p.read_bytes()).hexdigest(),p.as_posix())
```

| Generated file under dist/client | Final SHA-256 on Windows and Linux |
|---|---|
| index.html | 41f6e284c6e9095afe0cf1f92d5377356ec0e5bfde83aa0e9914d843d152ee45 |
| styles.css | a724b105891a52fa73ad2852fcb54f940eafa35e469aec2c6aed86aa7cd77379 |
| asset-manifest.json | 5fe11b30b3371e77fea1b726766e476704f3a010ae69e6dd2e2d594c4afff2d1 |
| assets/main-CWW62N6M.js | 1f0604170f10cf76d28f95c34ae80e0c561a2a3aaed39efca4bcbde3285fedff |
| assets/crypto-worker-IWEX4DD4.js | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 |

The main bundle contains the views and navigation/appearance modules. The worker file contains zero bytes. The only storage access in the shipped graph reads or writes the theme preference. The SVG namespace is an identifier used by createElementNS. Both builds emitted the same five files.

## Runtime and dependency evidence

Windows 11 Pro build 26200 x64 on NTFS and Ubuntu 26.04 x86_64 on WSL2 kernel 6.6.87.2 with an ext4 work directory. Both used Node 26.13.1 and bundled npm 11.20.0. The Windows node.exe SHA-256 was `f5109dc868ec38703ad8f305e0aceece717cb60d4889873f434017af4e96cccb`. The Linux x64 tar.xz matched the published SHA-256 `5c063e46bab0fbc1c17cc445d7ff129cbdcd0471be6ed83b6ab864f8143bc864`. SQLite reported 3.54.1. [Node release and checksums](https://nodejs.org/en/blog/release/v26.13.1)

The reviewed lock SHA-256 was `c456bf18d05d9c499c1b0e4f8dd196bec42e1e26b88c7b75df92a001c5e71d7c`. Direct registry integrity fields agreed with the lock for all seven pins. All 60 dependency entries specified the npm registry and a SHA-512 integrity field. The 35 installed Windows package versions matched the lock. The lock marks esbuild as the only package with an installation script. Both clean installs disabled lifecycle scripts and used esbuild's platform package.

| Installed exact pin | Evidence and boundary |
|---|---|
| @noble/ciphers 2.4.0 | Tested gcmsiv on one published AES-256-GCM-SIV case and a modified tag. Its README attributes external review to version 1.0.0. [Vector source](https://www.rfc-editor.org/rfc/rfc8452#appendix-C.2) · [Cure53 report](https://cure53.de/audit-report_noble-crypto-libs.pdf) |
| @noble/hashes 2.4.0 | SHA3-512, HMAC and HKDF results matched Node on the synthetic inputs below. The 1.0.0 review excluded blake3, sha3-addons, sha1 and argon2 per the installed README. [Cure53 report](https://cure53.de/pentest-report_hashing-libs.pdf) |
| @noble/post-quantum 0.7.1 | Checked standard-mode DSA sign/verify, KEM encapsulate/decapsulate and declared byte lengths. The authors describe a self-review of 0.6.1 and do not claim independent audit or constant-time JS. Official Chaff integration and independent ACVP vector evidence remain pending. [Tagged security documentation](https://raw.githubusercontent.com/paulmillr/noble-post-quantum/0.7.1/README.md) |
| @simplewebauthn/server 14.1.0 and ws 8.23.0 | Imported four ceremony methods and WebSocketServer. Inspected installed verifier code for expectedOrigin, expectedRPID and UV options. Chaff has no registration, verification or socket-upgrade call sites. |
| esbuild 0.28.2 and @playwright/test 1.65.1 | Actual build, generated assets, negative builds and pinned browser engines exercised. The Windows platform binary package declares MIT and relies on the parent esbuild package for the license file. Redistribution notice reconciliation remains open. |

The Windows registry advisory query returned zero listed vulnerabilities. npm verified 35 registry signatures and 27 attestations. These counts apply to the installed Windows packages. Audit scope for the exact cipher/hash versions and external review of the Chaff composition remain unestablished.

## Commands and observed outcomes

Windows commands ran in PowerShell with the toolchain selected for this shell.

```powershell
$chaffRuntime = Join-Path $env:TEMP 'chaff-node-26.13.1/node-v26.13.1-win-x64'
$env:Path = "$chaffRuntime;$env:Path"
```

| Command | Where and outcome |
|---|---|
| `git rev-parse --show-toplevel`, `git ls-files`, `git status --short --branch` | Confirmed E:/proj/chaff, license-only commit and untracked implementation on master. Preserved the working tree. |
| `node --version`, `npm.cmd --version`, `npm.cmd ls --all` | Exit 0. Exact runtime and direct pins above. The platform-specific optional packages resolve for the host. |
| `npm.cmd test` before corrections | Exit 0 with 9 passes and 16 TODO. |
| `node --test test/scaffold/tooling.test.js test/scaffold/modules.test.js` after adding regressions, before fixes | Exit 1. Server source accepted, rejected worker bytes written, missing entry mapping accepted, and request() returned the wrong exception type. After fixes exit 0 with 11 passes and 16 TODO. |
| `node --test test/scaffold/ui.test.js` after adding the live-region regression, before the markup fix | Exit 1 with 2 passes and 1 failure. The only status lived under the replaced main element. |
| `node --test --test-name-pattern='local proxy' test/scaffold/tooling.test.js` before the proxy correction | Exit 1. The original example had no loopback binding. The final suite passes this check. |
| `npm.cmd run build`, `npm.cmd test`, `npm.cmd run test:scaffold` after corrections | Each exited 0. Each suite reported 15 passes, 0 failures and 16 TODO. Node includes the parent build-regression test in its pass count. |
| `npm.cmd run test:unit`, `npm.cmd run test:integration`, `npm.cmd run test:e2e`, `npm.cmd run test:release` | Each exited 1 with a missing script. No functional suite ran from these commands. |
| `npm.cmd audit --json --fetch-retries=0 --fetch-timeout=20000` | Exit 0. Zero advisories reported on the review date. |
| `npm.cmd ci --ignore-scripts --no-audit --no-fund` in a fresh Windows checkout directory | Exit 0, 35 packages using the existing cache. Build and scaffold rerun passed. |
| `npm.cmd audit signatures --fetch-retries=0 --fetch-timeout=20000` in that clean directory | Exit 0. Signature and attestation counts above. |
| `npm.cmd ci --ignore-scripts --no-audit --no-fund --cache $emptyCache --fetch-retries=0` in a fresh Windows directory and `npm ci --ignore-scripts --no-audit --no-fund` on WSL2/ext4 | Each exited 1. The registry returned HTTP 404 for the locked @peculiar/asn1-rsa 2.11.1 tarball. Windows direct GET also returned 404. The package version metadata continued to advertise the same URL. |
| `npm cache add "$verifiedTarball"`, `npm ci --prefer-offline --ignore-scripts --no-audit --no-fund --fetch-retries=0`, `npm run build`, `npm run test:scaffold` | WSL2/ext4 with a fresh isolated npm cache seeded with just the verified tarball. All exited 0, 35 packages installed. With the final proxy regression the scaffold suite reported 15 passes and 16 TODO. All five artifact hashes matched Windows. |
| `node node_modules/playwright/cli.js install --only-shell chromium firefox webkit` | Exit 0 on Windows with PLAYWRIGHT_SKIP_BROWSER_GC=1. The three browser versions are recorded below. |

The cached RSA tarball was 6,773 bytes. Its SHA-512 was `e8ac0a1a3ba5178f3d0a989d66a92880d80b8faa06ce00b804bd850a533c3ee250e2de4da93e2ae1ae80e2fad2c4120184c9cbf2119890b3a96d5c3456adfc4f`, exactly the lock's integrity value. An empty-cache reproduction still requires a reliable source for these bytes or a reviewed dependency update. [npm registry metadata](https://registry.npmjs.org/@peculiar/asn1-rsa/2.11.1)

The Windows cache used for the successful run was under LOCALAPPDATA/npm-cache. To recover the exact archive on this host, the review read the content-addressed file named by the lock's SHA-512, verified its full digest and then supplied those bytes to the isolated Linux cache. The following PowerShell uses the same digest and creates a unique temporary destination.

```powershell
$expectedRsaDigest = 'e8ac0a1a3ba5178f3d0a989d66a92880d80b8faa06ce00b804bd850a533c3ee250e2de4da93e2ae1ae80e2fad2c4120184c9cbf2119890b3a96d5c3456adfc4f'
$npmCacheRoot = (npm.cmd config get cache).Trim()
$cacheObject = Join-Path $npmCacheRoot ('_cacache/content-v2/sha512/e8/ac/' + $expectedRsaDigest.Substring(4))
$verifiedTarball = Join-Path $env:TEMP ('chaff-rsa-' + [guid]::NewGuid() + '.tgz')
Copy-Item -LiteralPath $cacheObject -Destination $verifiedTarball
if ((Get-FileHash -Algorithm SHA512 -LiteralPath $verifiedTarball).Hash -ne $expectedRsaDigest) {
  throw 'Cached archive failed its pinned integrity check'
}
```

## Development proxy

The pinned Caddy 2.11.9 Linux x64 archive SHA-256 was `5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb`, matching the upstream release metadata. `caddy adapt --config ops/Caddyfile.example --adapter caddyfile` originally returned `:443`. After the correction it returned only `127.0.0.1:80`, `[::1]:80`, `127.0.0.1:443` and `[::1]:443`. [Caddy release](https://github.com/caddyserver/caddy/releases/tag/v2.11.9) · [Listener binding](https://caddyserver.com/docs/caddyfile/directives/bind)

On WSL2 the review copied the corrected example, set unused high HTTP/HTTPS ports, disabled the admin API and set `skip_install_trust`. It used isolated XDG data and config directories. `caddy validate --config Caddyfile.test --adapter caddyfile` exited 0. With `caddy run --config Caddyfile.test --adapter caddyfile`, `ss -H -ltn` and `ss -H -lun` showed only both loopback addresses for the test HTTP/HTTPS TCP listeners and HTTPS UDP listener. Both address families returned HTTP 308 to the expected localhost URL and completed TLS 1.3 with the temporary CA verified. The process was stopped. The probe did not exercise an application upstream or proxy draining.

## Executable probes

From the application root on Windows, the following command runs the four JavaScript blocks below in source order. It uses the pinned node executable, installed packages and installed browser engines. Each probe also ran independently. The SQLite probe writes a fresh temporary directory on the current filesystem and removes it on exit.

```powershell
$reviewText = Get-Content -Raw -Encoding utf8 -LiteralPath docs/release-evidence.md
$probes = [regex]::Matches($reviewText, '(?ms)^```javascript\r?\n(.*?)\r?\n```\r?$')
foreach ($probe in $probes) {
  $probe.Groups[1].Value | node --input-type=module -
  if ($LASTEXITCODE -ne 0) { throw "Review probe failed with exit $LASTEXITCODE" }
}
```

### Packages

All assertions passed. Versioned registry metadata was checked independently of package download availability.

```javascript
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
const pkg = JSON.parse(await readFile('package.json'));
const lock = JSON.parse(await readFile('package-lock.json'));
const records = Object.entries(lock.packages).filter(([name]) => name);
let installed = 0;
const licenseFilesMissing = [], lifecycle = [];
for (const [dir,record] of records) {
  assert.equal(new URL(record.resolved).origin,'https://registry.npmjs.org');
  assert.match(record.integrity,/^sha512-/);
  if (record.hasInstallScript) lifecycle.push(dir);
  let metadata;
  try { metadata = JSON.parse(await readFile(dir + '/package.json')); }
  catch (err) { if (err.code === 'ENOENT' && record.optional) continue; throw err; }
  assert.equal(metadata.version,record.version);
  installed++;
  const files = await readdir(dir);
  if (!files.some(name => /^(licen[cs]e|copying)([.-]|$)/i.test(name))) licenseFilesMissing.push(dir);
}
const pins = Object.entries({...pkg.dependencies,...pkg.devDependencies});
for (const [name, version] of pins) {
  const response = await fetch('https://registry.npmjs.org/' + name + '/' + version, {signal:AbortSignal.timeout(15000)});
  assert.equal(response.status,200);
  const entry = await response.json();
  assert.equal(entry.dist.integrity,lock.packages['node_modules/'+name].integrity);
}
console.log({lockRecords:records.length, installed, directRegistryMatches:pins.length, lifecycle, licenseFilesMissing});
```

### Components

Exit 0 on Windows. The single RFC case is Appendix C.2's empty plaintext/AAD case. The DSA/KEM samples use generated synthetic keys. No Chaff codec, envelope or device protocol runs here.

```javascript
import assert from 'node:assert/strict';
import { hkdfSync, createHash, createHmac, argon2 } from 'node:crypto';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { extract, expand } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { gcmsiv } from '@noble/ciphers/aes.js';
import { ml_kem1024 as kem } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 as dsa } from '@noble/post-quantum/ml-dsa.js';
import * as webauthn from '@simplewebauthn/server';
import { WebSocketServer } from 'ws';
for (const fn of ['generateRegistrationOptions','verifyRegistrationResponse','generateAuthenticationOptions','verifyAuthenticationResponse']) assert.equal(typeof webauthn[fn], 'function');
assert.equal(typeof WebSocketServer, 'function');
assert.equal(typeof argon2, 'function');
const key = Buffer.alloc(32), nonce = Buffer.alloc(12), empty = Buffer.alloc(0);
key[0] = 1; nonce[0] = 3;
const result = gcmsiv(key, nonce, empty).encrypt(empty);
assert.equal(Buffer.from(result).toString('hex'), '07f5f4169bbf55a8400cd47ea6fd400f');
result[0] ^= 1;
assert.throws(() => gcmsiv(key, nonce, empty).decrypt(result));
const sample = Buffer.from('synthetic component review');
assert.deepEqual(Buffer.from(sha3_512(sample)), createHash('sha3-512').update(sample).digest());
assert.deepEqual(Buffer.from(hmac(sha3_512, key, sample)), createHmac('sha3-512', key).update(sample).digest());
assert.deepEqual(Buffer.from(expand(sha3_512, extract(sha3_512, key, nonce), sample, 32)), Buffer.from(hkdfSync('sha3-512', key, nonce, sample, 32)));
const signer = dsa.keygen(), sig = dsa.sign(sample, signer.secretKey);
assert.deepEqual([signer.publicKey.length,signer.secretKey.length,sig.length],[2592,4896,4627]);
assert.equal(dsa.verify(sig,sample,signer.publicKey),true);
assert.equal(dsa.verify(sig,empty,signer.publicKey),false);
const recipient = kem.keygen(), encapsulated = kem.encapsulate(recipient.publicKey);
assert.deepEqual([recipient.publicKey.length,recipient.secretKey.length,encapsulated.cipherText.length,encapsulated.sharedSecret.length],[1568,3168,1568,32]);
assert.deepEqual(kem.decapsulate(encapsulated.cipherText,recipient.secretKey),encapsulated.sharedSecret);
console.log('PASS component API, one RFC 8452 C.2 vector, digest/KDF/MAC comparisons and synthetic DSA/KEM');
```

### SQLite process exits

Exit 0 on Windows/NTFS and WSL2/ext4. The child exited 17 immediately before or after COMMIT. Fresh connections saw 0 and 1 respectively and both integrity checks returned ok. This tests one WAL-mode database. Application freeze, publication, a separate monotonic guard and physical power loss require their own tests.

```javascript
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
const dir = await mkdtemp(path.resolve('.sqlite-review-'));
const filename = path.join(dir, 'probe.sqlite');
try {
  const db = new DatabaseSync(filename);
  db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=2000; PRAGMA temp_store=MEMORY');
  for (const [name, value] of Object.entries({foreign_keys:1,journal_mode:'wal',synchronous:2,busy_timeout:2000,temp_store:2})) {
    assert.equal(Object.values(db.prepare('PRAGMA '+name).get())[0], value);
  }
  db.exec('CREATE TABLE state(n INTEGER NOT NULL) STRICT; INSERT INTO state VALUES(0)');
  db.close();
  for (const commit of [false, true]) {
    const child = spawnSync(process.execPath, ['--input-type=module','-e', `
      import { DatabaseSync } from 'node:sqlite';
      const db = new DatabaseSync(process.argv[1]);
      db.exec('PRAGMA synchronous=FULL; BEGIN IMMEDIATE; UPDATE state SET n=1');
      if (process.argv[2] === 'true') db.exec('COMMIT');
      process.exit(17);
    `,filename,String(commit)], {encoding:'utf8'});
    assert.equal(child.status,17,child.stderr);
    const reader = new DatabaseSync(filename);
    assert.equal(reader.prepare('SELECT n FROM state').get().n,Number(commit));
    assert.equal(reader.prepare('PRAGMA integrity_check').get().integrity_check,'ok');
    console.log('SQLite', reader.prepare('SELECT sqlite_version() AS v').get().v, 'after commit:',commit,'stored:',Number(commit));
    reader.close();
  }
} finally { await rm(dir, {recursive:true, force:true}); }
```

### Browser preview

Exit 0 on Windows in Chromium 159.0.8154.6, Firefox 159.0 and WebKit 27.2. Two isolated contexts per engine used real locally served built assets. Before the fix, the rendered page lost its accessible status. An early WebKit harness run moved focus before hash navigation settled. The final probe waits for the selected route and heading focus. It checks keyboard navigation, disabled actions, dialog Escape/focus return, theme isolation across contexts and persistence on reload, narrow-screen overflow and unexpected network activity. It exercises HTTP loopback and a reduced-motion preference. Screen-reader speech, OS zoom, HTTPS/passkeys and the product workflows remain untested.

```javascript
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { chromium, firefox, webkit, expect } from '@playwright/test';
const base = 'dist/client/';
const manifest = JSON.parse(await readFile(base + 'asset-manifest.json', 'utf8'));
const files = new Map();
for (const [route, file, type] of [
  ['/', 'index.html', 'text/html'], ['/styles.css', 'styles.css', 'text/css'],
  ...Object.values(manifest).map(file => ['/' + file, file, 'text/javascript']),
]) files.set(route, [await readFile(base + file), type]);
const server = createServer((req, res) => {
  const file = files.get(req.url);
  if (req.method !== 'GET' || !file) return res.writeHead(404).end();
  res.writeHead(200, { 'Content-Type': file[1] }).end(file[0]);
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const url = 'http://127.0.0.1:' + server.address().port;
try {
  for (const engine of [chromium, firefox, webkit]) {
    let browser;
    try {
      browser = await engine.launch();
      console.log(engine.name(), browser.version());
      const events = [];
      const a = await browser.newContext({ viewport: { width: 1280, height: 800 } });
      const b = await browser.newContext({ viewport: { width: 320, height: 640 }, reducedMotion: 'reduce' });
      for (const context of [a, b]) {
        context.on('page', page => {
          page.on('pageerror', error => events.push(error.message));
          page.on('websocket', () => events.push('unexpected WebSocket'));
          page.on('request', req => {
            if (req.method() !== 'GET' || !files.has(new URL(req.url()).pathname) || new URL(req.url()).origin !== url) events.push(req.url());
          });
        });
      }
      const [desktop, mobile] = await Promise.all([a.newPage(), b.newPage()]);
      const screens = [
        ['Inbox', 'Private conversations', ['Send']], ['Account', 'Account access', ['Continue']],
        ['Devices', 'Devices', ['Compare device fingerprint', 'Approve device']],
        ['Protection', 'Conversation protection', ['Start rotation', 'Start emergency protection']],
        ['Cover traffic', 'Cover traffic', ['Enable cover traffic']],
      ];
      for (const page of [desktop, mobile]) {
        await page.goto(url);
        for (const [screen, heading, controls] of screens) {
          const link = page.getByRole('navigation').getByRole('link', { name: screen, exact: true });
          await link.focus();
          await page.keyboard.press('Enter');
          await expect(page.getByRole('heading', { level: 1 })).toHaveText(heading);
          await expect(link).toHaveAttribute('aria-current', 'page');
          await expect(page.getByRole('heading', { level: 1 })).toBeFocused();
          for (const name of controls) await expect(page.getByRole('button', { name, exact: true })).toBeDisabled();
          if (screen === 'Account') await expect(page.locator('#password')).toBeDisabled();
        }
      }
      const appearance = mobile.getByRole('button', { name: 'Appearance' });
      for (const theme of ['paper', 'terminal', 'relay']) {
        await appearance.focus();
        await mobile.keyboard.press('Enter');
        const dialog = mobile.getByRole('dialog');
        await expect(dialog).toBeVisible();
        await dialog.locator('input[value="' + theme + '"]').check();
        await mobile.keyboard.press('Escape');
        await expect(appearance).toBeFocused();
        await mobile.reload();
        await expect(mobile.locator('html')).toHaveAttribute('data-theme', theme);
        await expect(desktop.locator('html')).toHaveAttribute('data-theme', 'relay');
        for (const [screen] of screens) {
          await mobile.getByRole('navigation').getByRole('link', { name: screen, exact: true }).click();
          await expect(mobile.getByRole('navigation').getByRole('link', { name: screen, exact: true })).toHaveAttribute('aria-current', 'page');
          assert.ok(await mobile.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), '320px overflow in ' + theme + ' ' + screen);
        }
      }
      assert.deepEqual(events, []);
      await expect(desktop.getByRole('status')).toBeVisible({ timeout: 1200 });
      await expect(mobile.getByRole('status')).toBeVisible({ timeout: 1200 });
      console.log('PASS preview in two contexts, 5 routes, 3 themes at 320px');
    } catch (error) {
      console.error(engine.name(), error.message);
      process.exitCode = 1;
    } finally { await browser?.close(); }
  }
} finally { await new Promise(resolve => server.close(resolve)); }
```
