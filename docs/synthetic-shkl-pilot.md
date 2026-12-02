# Synthetic Chaff and SWIFT pilot

The pilot uses synthetic accounts and SHKL on Ubuntu 26.04 in WSL2. The three HTTPS origins bind to loopback and use the pilot CA. The wallet stays on a separate hostname from Chaff, so Chrome preserves the wallet popup without sharing the Chaff session cookie across those origins.

| Component | Local endpoint |
|---|---|
| Chaff | `https://chaff-pilot.localhost:29443/` |
| SWIFT wallet | `https://wallet-pilot.localhost:29444/swift-wallet.html` |
| SWIFT ledger checkpoint | `https://ledger-pilot.localhost:29445/v2/checkpoint` |

The build, TLS leaf, Node application, ledger, and checkpoint authority are installed under `/srv/chaff-swift-pilot-20261127`. The pilot CA certificate and synthetic network trust pin are in its `public` directory. Use the certificate explicitly for CLI checks or trust it in a dedicated test browser profile. The pilot fixtures used the CA for HTTPS client checks and the exact leaf public key for Chromium.

```bash
pilot=/srv/chaff-swift-pilot-20261127
curl --cacert "$pilot/public/pilot-ca.pem" https://ledger-pilot.localhost:29445/v2/checkpoint
```

The Windows Schannel client reached Chaff using the pilot CA and `--ssl-revoke-best-effort`. The private pilot CA has no revocation endpoint.

After a WSL restart, a local administrator can remount the pilot volumes and start the services from PowerShell.

```powershell
wsl -d Ubuntu-26.04 -u root -- /srv/chaff-swift-pilot-20261127/start-pilot.sh
```

The Chaff guard is on an ext4 volume backed by E:. The checkpoint authority uses its own service identity and an ext4 volume backed by F:. The application, ledger, and private quarantine use the WSL2 ext4 disk backed by C:. The backup operator can read the quarantined Chaff, ledger, and mirror copies. The guard, authority state, and signer material remain in their service domains. Windows and WSL administrators share control of the host.

The fault relay was enabled only during recovery drills. Normal operation connects the ledger to the authority's private loopback listener. The pilot uses its own service units and local ports.

[Pilot report](release-artifacts/synthetic-shkl-pilot-20261127.json) · [Candidate ledger](release-candidate-evidence.json) · [Real-value release requirements](swift-transfers.md#real-value-release)
