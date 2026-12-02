# Chaff release assessment

**HOLD for production, sensitive data, or redeemable SHKL.** The 2026-11-27 candidate is installed as a loopback HTTPS pilot with synthetic SHKL and a separately mounted checkpoint authority. Production startup requires a mounted guard volume, a built admission pin and evidence for the approved build. An enabled wallet also requires evidence identifying its exact delivery artifacts. Public deployment controls, independent reviews, and operator acceptance remain open. [Production candidate ledger](release-candidate-evidence.json) · [Installed SHKL pilot](synthetic-shkl-pilot.md)

The earlier private WSL2 pilot ran over loopback with synthetic data. Its copy-control sign-off and Chromium, Firefox, and Windows Hello evidence remain scoped to that pilot. That ledger verified 10 of 24 gates on its own source revision. Native WebKit/Safari coverage, other matrix cases, supply-chain disposition, and independent review remain open. [Historical pilot ledger](release-evidence.json) · [Installed pilot browser results](release-evidence.md#installed-pilot-browser-and-device-workflows) · [Remaining evidence](release-gaps.md)

## Historical scaffold assessment

The earlier source baseline on 2026-11-18 served a static synthetic-data preview. The table below records the disposition of that baseline.

| Use | Decision | Basis |
|---|---|---|
| Local static preview with synthetic data | PASS | The reviewed assets built identically on Windows and WSL2 using verified cached dependency bytes. Three Windows browser engines exercised the five screens, disabled actions and isolated theme settings. |
| Functional local messaging prototype | HOLD | S01–S09 have no implementation handoff. None of the 16 functional test groups has executed against Chaff. |
| Limited supervised non-sensitive pilot | HOLD | Requires functional evidence, independent cold installation, real passkeys/devices, proxy and storage controls, fault/restore and capacity tests. |
| Sensitive data or stronger deployment | HOLD | Also requires independent protocol, implementation and operational review and the operator's privacy and retention assessment. |

The historical scaffold baseline was `44a7cb899b989e6e687605719bb2a7e35e1adf8120fe3d921295b0f20aa580dc`. The original Git commit identifies only the license. Source hashing, exact versions, test commands, failed cold installs and browser/SQLite probes are in the [release evidence](release-evidence.md).

This assessment covers the reviewed bytes. The design assumes trusted served JavaScript, uncompromised device signing/decryption keys, an honest migrator and a service that controls all matching ciphertext copies in scope. Retained ciphertext with its epoch root remains readable. A participant may retain plaintext or attest falsely. Cover timing and attachment activity can remain visible. Those limits persist even in a future working implementation.

**Responsibility and timing.** As of 2026-11-18 Sol resumes at S01 and provides S09 evidence before functional Astra review. S09 and the deployment owner must resolve cold installation, signature/license evidence, proxy/storage ownership and restore/capacity gates before a pilot. The project owner commissions the independent review before stronger use. No release date has been established.
