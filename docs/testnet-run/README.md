# Monad testnet run (Dec 5 2026)

Console output (colours, countdowns and error stack traces removed; the last two lines of demo1 were
added by hand, see the notes below) of the four demos and the
peer-accreditation flow, run against the contracts below on Monad testnet (chain 10143),
deploy block 85521749. Every `⛓` line is a real transaction: search the block number on
[monadvision](https://testnet.monadvision.com) to inspect it. The README lists full links for the key ones.

| Contract | Address |
|---|---|
| SecurityCouncil | [`0xfad2399671ca643981bea85c84025387b80ffd66`](https://testnet.monadvision.com/address/0xfad2399671ca643981bea85c84025387b80ffd66) |
| StakeVault | [`0x338b11757723fc1eb140bbddda05f2dfacdfd8c1`](https://testnet.monadvision.com/address/0x338b11757723fc1eb140bbddda05f2dfacdfd8c1) |
| ToolRegistry | [`0xfd4085646a6758e56d9a8a6980bffaa25d06fabc`](https://testnet.monadvision.com/address/0xfd4085646a6758e56d9a8a6980bffaa25d06fabc) |
| GlobalRevocation | [`0x4fe65ce14f98898d10e4c22c7735a12db54d703e`](https://testnet.monadvision.com/address/0x4fe65ce14f98898d10e4c22c7735a12db54d703e) |
| ThreatCaseManager | [`0xb916e88e942974f91472bbe9ce7e92d7872ff740`](https://testnet.monadvision.com/address/0xb916e88e942974f91472bbe9ce7e92d7872ff740) |
| CouncilArbitrator | [`0x17e30e2a8374f63cb11e9c9914fd0f0bcc206fdc`](https://testnet.monadvision.com/address/0x17e30e2a8374f63cb11e9c9914fd0f0bcc206fdc) |
| MockERC8257Registry | [`0x6fa7cd62a3d5030384810dd322dc539d0e30397b`](https://testnet.monadvision.com/address/0x6fa7cd62a3d5030384810dd322dc539d0e30397b) |

| File | What it shows |
|---|---|
| [demo1.txt](demo1.txt) | Poisoned update. Company A's proxy blocks it locally and files a bonded report; the 2-of-3 quarantine reaches B and C 2.6 s and 2.9 s after the receipt; B and C keep working on the last approved version; independent auditors vote Upheld; the version is revoked and the careless approver's bond is slashed |
| [demo2.txt](demo2.txt) | False report attack. A competitor fabricates evidence; the publisher's counter-proof is a hash recomputation; the ERC-792 arbitrator rules `Fraudulent` behind a public timelock and the attacker's bond goes to the publisher. Then an honest but wrong report is `Rejected` and its bond returned |
| [demo3.txt](demo3.txt) | Code-only rug pull (postmark-mcp style): manifest byte-identical, package changed. The package-hash check catches it, two auditors quarantine the *artifact* with no council, the clean release keeps working everywhere |
| [demo4.txt](demo4.txt) | No publisher onboarding: an ERC-8257 tool is imported permissionlessly; when its creator swaps the hash, anyone syncs it and it becomes Pending until audited |
| [peer-accreditation.txt](peer-accreditation.txt) | Auditors admit auditors: a newcomer stakes, two accredited auditors vouch with their own bond, the accreditation is queued behind a public 2-day delay with no council action |

Two honest notes about this run:

* Demo 1's final `resolveCase` was sent from the `council3` wallet because the deployer wallet ran
  out of gas; `resolveCase` is callable by anyone, so this changes nothing. Verified on-chain after
  the run: case #1 is `Resolved` / `Upheld` and `carelessAuditor` was slashed 0.01 MON.
* Protection times depend on the proxies' 2 s polling over a public RPC (2-10 s across runs);
  against a local node they are 200-400 ms.

Reproduce: `npm run testnet:wallet`, fund the printed address (~4 MON), `npm run testnet`, then
`npm run testnet:demo1` ... `testnet:demo4` and `npm run testnet:peer` in a second terminal.
