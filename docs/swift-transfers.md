# SWIFT-PQ transfers in Chaff

## Wallet handoff

Set `CHAFF_SWIFT_WALLET_URL` to the trusted HTTPS URL of the shielded SHKL wallet, then rebuild Chaff. Build the wallet with `SWIFT_CHAFF_ORIGIN` set to this Chaff deployment’s exact origin. Use separate origins and preserve any existing `CHAFF_ADMISSION_PIN_FILE` setting.

1. Open a verified conversation and select **Share SWIFT wallet address**. Unlock or create a wallet, return the address, and send it in the conversation.
2. The peer selects **Send SHKL in SWIFT** from the verified address message. The wallet verifies the operator-provided network trust pin on first use, then handles recipient review, local proof generation, and submission.
3. After ledger verification, return the receipt and review it in the composer before sending. **Verify in SWIFT** checks the receipt tag and amount against the recipient’s locally verified note.

Addresses and receipts travel as signed, encrypted Chaff messages. Wallet passwords and proof witnesses remain in the wallet. The version 2 popup initially receives a random nonce. Chaff then sends payment details through an origin-checked message. It accepts the result for the active verified archive and stages it for review. Sending the staged message is a separate action. Use the wallet's receipt history to recover a result when the Chaff conversation has changed or the wallet cannot return it. The shielded ledger publishes commitments, nullifiers, proofs and encrypted notes.

Historical version 1 messages remain readable. Their actions require an explicit `CHAFF_SWIFT_V1_WALLET_URL`. The legacy popup protocol puts payment identifiers in its URL fragment.

## Real-value release

The production release gate checks the built Chaff client and requires `results.SHKL_TRANSFERS` when either wallet URL is enabled. Record the independent review of the delivery artifacts and network in that gate. Set `deploymentSha256` to the `sha256` from `node scripts/release-check.mjs --deployment`. Include `swiftArtifacts.wallets`, one entry per distinct configured wallet URL with `url`, `path`, and `sha256`. Include `swiftArtifacts.ledger` and `swiftArtifacts.checkpointAuthority` with `path` and `sha256` for the reviewed artifacts. Keep these files inside the evidence package and keep credentials, seeds, and live databases outside it.

Exercise the shielded payment and receipt flow, interrupted submissions, repeat submission, wallet reopen, and checkpoint recovery in a network with synthetic balances before enabling real value. Validate that the actual HTTPS configuration preserves the browser popup opener relationship needed by the handoff. Follow the evidence package layout in the [Chaff operations guide](../ops/README.md#evidence-ledger).

Operate the SWIFT ledger and checkpoint authority in independent administrative and restore domains. Keep the treasury seed offline. Distribute the wallet, API origin and network trust pin through an operator-authenticated channel. Exercise recovery using the actual production backup policy and confirm who owns treasury issuance, redemption, incident response and wallet support. The production review needs to cover those operating terms as well as cryptographic and implementation correctness.

## Local verification

The optional Chromium workflow requires the C server and native treasury tool to be built in the SWIFT workspace. Set `CHAFF_TEST_SWIFT_ROOT` to that workspace, then run `npm run test:e2e` with the usual Chaff browser test settings and a Rust environment that can build the wallet’s WASM target. The workflow provisions a temporary SHKL network and launches a separate checkpoint authority before testing payment and receipt verification. For deployment, keep the authority’s state outside the ledger host’s restore domain.

Set `CHAFF_TEST_SWIFT_ROLLOVER=1` after building the optional `swift-pq-boundary-fixture` target in SWIFT, then run `npm run test:e2e -- --grep "SHKL payments"`. The browser sends a payment that promotes the tree, reopens the wallet from encrypted local pages, and sends another payment using the depth-24 proof version. Both receipts are verified through Chaff.
