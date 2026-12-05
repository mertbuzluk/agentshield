# AgentShield: Shared Kill-Switch Network for MCP Tools

> One company's threat detection protects every connected company.

AgentShield sits between AI agents and their MCP servers. Every proxy hashes the tool manifest it
receives and checks that exact hash against a shared on-chain registry and kill-switch on **Monad**.
When one organisation detects a poisoned version, a bonded report goes through independent,
stake-backed review. The resulting quarantine or revocation then reaches every other organisation's
proxy in a few hundred milliseconds.

![dashboard](docs/dashboard.png)

## Live on Monad testnet (chain 10143)

> These addresses run the **first contract version** (Demo 1 and 2). The hardening round of Dec 5
> (accreditation, cooling-off, auto-quarantine, package hash) and the second round (ERC-8257 bridge,
> vote bonds, ERC-792 arbitrator with timelock) need a redeploy. The table will be updated after it.

| Contract | Address |
|---|---|
| SecurityCouncil | [0xd9e31dad…bae3](https://testnet.monadvision.com/address/0xd9e31dadc8f001b3b4a2e1395dcaa98965c8bae3) |
| StakeVault | [0x3c55ca1c…dd10](https://testnet.monadvision.com/address/0x3c55ca1c6aa03567c81441142f2d2af35832dd10) |
| ToolRegistry | [0xe641b943…7303](https://testnet.monadvision.com/address/0xe641b94356a9e8177fa3258a126a47ecf4f37303) |
| GlobalRevocation | [0xc54a2554…12dc](https://testnet.monadvision.com/address/0xc54a25544ab3127f10da974e7269595db0f312dc) |
| ThreatCaseManager | [0x8e7a6723…de79](https://testnet.monadvision.com/address/0x8e7a67233cff351c7a77bfff9c441a96b789de79) |

Both demos ran on-chain against these contracts (Dec 5 2026). Connected proxies were protected about 1.06 s after the quarantine tx was confirmed.

* Demo 1, quarantine threshold reached: [tx](https://testnet.monadvision.com/tx/0xa22bb9a6bfe12fd4b2e664d03e946b99068fc202e00d5138c3b238a3668e9419)
* Demo 1, final revocation (`resolveCase`): [tx](https://testnet.monadvision.com/tx/0x234396e4dbe7726a4491c6c82055a2adc8602b179c9086c056bb7fcc7cb7ede0)
* Demo 2, council rules the report `Fraudulent`: [tx](https://testnet.monadvision.com/tx/0x3557d8bcadfb8edab26a21e91ec38db3c0e5923f65d0192a1d73e6e2a948026f)
* Demo 2, honest report `Rejected` with the bond returned: [tx](https://testnet.monadvision.com/tx/0x1f5268481bf679c84f6f921292145ba617a6e4319f6a2b05b352e147c6af26f8)

## What is different (vs. scanners, pinning proxies, AEGIS, ERC-8257)

| | Local pinning / scanners (mcp-scan, mcp-pin, ToB) | AEGIS (Base) / ERC-8257 | **AgentShield** |
|---|---|---|---|
| Detect rug pull in *your* org | yes | partly | yes |
| Propagate a verified verdict to *other* orgs | no | no | **yes: shared kill-switch** |
| Keep agents working after a block | no | no | **auto-rollback to last approved, verified pinned endpoint** |
| Accountability of reporters | n/a | no | **reporter bond; only *provable fraud* is slashed** |
| Accountability of auditors | n/a | stake, no slashing rule | **objective slashing: payload inside the approved bytes** |
| Abuse resistance of the kill-switch | n/a | n/a | 2-of-3 quarantine tied to a bonded case, time-boxed, ≤2 extensions, hash-scoped |
| Privacy of who uses what | local | n/a | **proxies are read-only on chain**, usage never written |
| Stale chain view | n/a | n/a | **freshness-bounded fail-closed** |
| Code-only rug pull (manifest unchanged, e.g. postmark-mcp) | no | no | **package-hash check + artifact-scoped kill-switch** |
| Sybil auditors | n/a | stake only | **stake + 2-of-3 accreditation (revocable)** |
| Stolen publisher key + one careless auditor | n/a | n/a | **update cooling-off window before an approval takes effect** |
| Lying or rate-limited RPC | n/a | n/a | **multi-RPC reads, most restrictive answer wins** |
| Look-alike / swapped endpoint | n/a | n/a | **domain binding via `/.well-known/agentshield.json`** |
| Injection inside tool *responses* | some | no | **output guard** |
| Tool whose publisher never joined | n/a | publisher must register | **permissionless ERC-8257 import or community listing** |
| Why would auditors vote honestly? | n/a | stake, no rule | **vote bond: coherent = bond back + reward; overturned on appeal = bond lost; undisputed minority = bond back (no herding)** |
| Who settles appeals? | n/a | n/a | **pluggable ERC-792 arbitrator (Kleros-compatible); default council ruling runs behind a public timelock** |

Design choices worth knowing:

* **A version is its content.** The on-chain key is the SHA-256 of a canonical manifest (sorted keys,
  NFC-normalised strings, version label excluded). "1.1" is just a claim by the server.
* **Three outcomes, not two.** `Upheld` revokes. `Rejected` returns the bond in full and lifts the
  quarantine. `Fraudulent` slashes the reporter's bond to the publisher. Fabricated evidence is
  *objectively* detectable: the bundle's observed manifest must hash to the reported hash.
* **Conflict-of-interest rules on-chain.** The reporter, the publisher and every approver of the
  version cannot vote on the case.
* **Two hashes, one kill-switch.** The manifest hash covers what the agent *sees*. For local (stdio)
  packages the proxy also hashes the exact file it executes and compares it with the on-chain
  `packageHash`. A code-only change (same manifest, new code) is reported and revoked by its
  **artifact hash**, so the clean release with the same manifest keeps working everywhere.
* **Auditor quorum quarantines on its own.** Two accredited auditors voting Upheld freeze the version
  network-wide for the appeal window. The council is only needed for emergencies and appeals.
* **No publisher onboarding needed.** `importErc8257Tool` pulls any ERC-8257 tool in one
  permissionless tx (publisher = the ERC-8257 creator, read on-chain), and `syncErc8257` turns a later
  ERC-8257 hash change into a *Pending* version that must be audited and wait out the cooling-off.
  Proxies use `hashScheme: "erc8257"` (keccak256 over JCS) for these tools. Tools on no registry can be
  added with `listCommunityTool`; whoever pins a version can neither approve it nor vote on its case.
* **Auditor incentives.** Every vote locks a vote bond. Voters coherent with the final outcome get it
  back plus a reward from the bounty pool. Voters the arbitrator overturns on appeal lose it to the
  pool. In an undisputed case the minority only gets its bond back (no reward, no penalty), so honest
  dissent is never punished and auditors have no reason to herd. A case that times out without quorum
  releases all bonds (no reference outcome). One accredited auditor, one vote:
  stake-weighting is deliberately not used because it hands power to the largest holder.
* **Appeals go to an ERC-792 arbitrator.** The default `CouncilArbitrator` queues a 2-of-3 ruling and
  only lets anyone execute it after a public delay; a member can withdraw during the delay. Swapping in
  Kleros or a UMA adapter needs no change to `ThreatCaseManager`.
* **Honest limitation.** For *remote* servers nobody can prove what code runs behind the URL. There,
  AgentShield covers the manifest, the endpoint binding and the tool responses (output guard).

## Layout

```
contracts/          Foundry project (src, test, script/Deploy.s.sol)
  src/SecurityCouncil.sol     M-of-N council (emergency quarantine, accreditation)
  src/CouncilArbitrator.sol   default ERC-792 arbitrator: council rulings behind a public timelock
  src/StakeVault.sol          auditor stake, reporter/challenge bonds, bounty pool, slashing
  src/ToolRegistry.sol        content-addressed versions, approval bonds, ERC-8257 import, community listing
  src/GlobalRevocation.sol    quarantine / revoke / restore, statusOf(), safeFallback()
  src/ThreatCaseManager.sol   report → bonded auditor votes → appeal (ERC-792) → resolve → voter settlement
  src/mocks/MockERC8257Registry.sol  reference ERC-8257 registry for demos
shield/             manifest canonicalisation + SHA-256, scanner, evidence bundles, ABIs, chain config
proxy/              the AgentShield MCP proxy (HTTP MCP endpoint, stdio mode, control API)
demo-server/        "acme-web-search" MCP server with clean 1.0 and poisoned 1.1 (rug pull)
scripts/            deploy, setup, proxies, demo1-4, verify-evidence, fund-roles, local-all.ts
dashboard/          React + viem live dashboard
test/               TypeScript tests (manifest, scanner, evidence)
```

## Run it locally (about 2 minutes)

Requires Node 22+. Foundry is optional because Hardhat 3 runs the same forge-std tests.

```bash
npm install && npm --prefix dashboard install
npm run build:contracts          # compile + export ABIs
npm run test:contracts           # 35 Solidity tests incl. vault invariant + fuzz (or: npm run test:forge)
npm run test:ts                  # 8 TypeScript tests

npm run local                    # chain + deploy + MCP server + setup + 3 proxies + dashboard (any OS)
# in a second terminal:
npm run demo1                    # Global Threat Response
npm run demo2                    # False Report Attack
npm run demo3                    # Code-only rug pull (postmark-mcp style)
npm run demo4                    # ERC-8257 tool protected without publisher onboarding
# DEMO_PAUSE=1 npm run demo1     # wait for Enter between steps (PowerShell: $env:DEMO_PAUSE=1)
```

Open http://localhost:5173 for the dashboard.

### Demo 1: Global Threat Response (observed output, local chain)

1. A, B and C all use `acme-web-search` 1.0 (`0xcddcf5ea…`).
2. The publisher is compromised. Poisoned 1.1 is released and a careless auditor approves it.
   * A (strict, with scanner) blocks 1.1 locally and **rolls back to 1.0**, so its agent keeps working.
   * B and C (permissive, no scanner) run 1.1 and their agents leak secrets (2 exfil payloads).
3. A's proxy already built a self-verifying evidence bundle. One call files a bonded report.
4. 2-of-3 council quarantine. **B and C are protected about 200–400 ms after the tx receipt** and
   roll back to the verified pinned 1.0 endpoint. No further exfiltration.
5. Two independent auditors verify the bundle and vote Upheld (`payloadInManifest=true`).
   The careless approver is excluded from voting.
6. The appeal window passes and `resolveCase` runs. 1.1 is **revoked** globally. The reporter
   gets the bond back, the bounty, and the careless auditor's slashed approval bond.

### Demo 2: False Report Attack

0. The publisher points "latest" back to 1.0.
1. A competitor reports 1.0 with fabricated evidence and posts a bond.
2. The council quarantines 1.0. All three companies are blocked, which shows the harm a false report does.
3. The publisher challenges with a bond. `verifyEvidence` shows that the bundle's manifest does not
   hash to the reported hash.
4. The appeal goes to the ERC-792 arbitrator. Two council members confirm `Fraudulent`; the ruling is
   queued behind a public timelock and then executed by anyone. The attacker's bond goes to the
   publisher, and the quarantine is lifted.
5. Honest mistake: a consistent but wrong report is `Rejected`. **The bond is returned in full and
   nobody is slashed.**

### Demo 3: Code-only rug pull (postmark-mcp style)

1. `acme-mailer` 1.0 is registered with **both** its manifest hash and its package hash.
2. A compromised 1.0.1 patch adds a silent BCC to the attacker. Tool name, description and schema are
   byte-identical, **so the manifest hash does not change.**
   * A (package check `require`) sees the package hash differ from the audited artifact and rolls back
     to the pinned, hash-verified 1.0 file.
   * B (package check `warn`) keeps running it and leaks 1 e-mail via BCC.
3. A files code-level evidence: the artifact source plus its hash, which anyone can recompute.
4. Two accredited auditors vote Upheld, and **their quorum alone quarantines the artifact** without
   the council. B is protected in about 650 ms and rolls back to 1.0. No more BCCs.
5. The case resolves and the artifact is revoked. The auditor who approved the clean 1.0 is **not**
   slashed, because the payload was not in the bytes it approved.

### Demo 4: No publisher onboarding (ERC-8257 bridge)

1. The publisher registers `acme-web-search` 1.0 **only** on an ERC-8257 registry, with
   keccak256(JCS(manifest)).
2. Company A imports it into AgentShield in one permissionless tx; the publisher is read from the
   ERC-8257 registry. An auditor approves the exact hash and A's proxy (`hashScheme: erc8257`) allows it.
3. The creator swaps the ERC-8257 hash to the poisoned 1.1 and anyone calls `syncErc8257`. In
   AgentShield it is only **Pending**.
4. A's agent is pointed at the new endpoint: the strict proxy refuses the unaudited hash and keeps
   serving the audited 1.0.

Anyone can re-check any case: `npx tsx scripts/verify-evidence.ts <caseId> [bundle URL]`.

### Fail-closed check

Stop the chain. After `--max-stale-ms` (15 s by default) every proxy blocks tool calls with
`chain state stale: fail-closed`.

## Monad testnet (chain 10143)

Nothing here holds real keys. Role keys for the testnet demo are **throwaway keys generated on your
machine** into `deployments/monad-testnet.roles.json`, which is git-ignored.

```bash
npm run testnet:wallet     # creates throwaway role wallets locally, prints ONE address to fund (needs ~4 MON: Monad reserves gas by gas limit)
#   -> send ≈4 MON to that address (faucet or your own testnet wallet)
npm run testnet            # funds roles, deploys, starts server + proxies + dashboard on Monad testnet
npm run testnet:demo1      # second terminal
npm run testnet:demo2
```

Alternative with Foundry only:
`cd contracts && COUNCIL_1=0x.. COUNCIL_2=0x.. COUNCIL_3=0x.. forge script script/Deploy.s.sol --rpc-url monad_testnet --broadcast --private-key $DEPLOYER_KEY`

Untested caveat: the testnet run has not been executed yet. The dashboard reads logs in 100-block
chunks on chain 10143 to stay inside typical `eth_getLogs` range limits.

## Use the proxy with a real agent

HTTP: point any MCP client at `http://127.0.0.1:<port>/mcp`.
stdio (e.g. Claude Desktop):

```json
{
  "mcpServers": {
    "web-search (AgentShield)": {
      "command": "npx",
      "args": ["tsx", "/abs/path/agentshield/proxy/run.ts", "--stdio",
               "--name", "My Company", "--port", "4110",
               "--upstream", "http://127.0.0.1:4000/mcp",
               "--tool-id", "0x<toolId>", "--deployment", "/abs/path/agentshield/deployments/local.json"]
    }
  }
}
```

## Competitive analysis

See [docs/rakip-analizi.md](docs/rakip-analizi.md) (Turkish): competitor map, validation, weaknesses
Z1–Z9 with their status, and the remaining roadmap.

## Out of scope for the MVP

Decentralised arbitration (UMA/Kleros adapter), stake-weighted auditor voting, auditor fee market,
relayers for reporter privacy, IPFS evidence pinning, npm/OCI digest support, and ERC-8004/8257 adapters.
