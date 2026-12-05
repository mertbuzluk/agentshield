# AgentShield: Shared Kill-Switch Network for MCP Tools

> One company's threat detection protects every connected company.

AgentShield sits between AI agents and their MCP servers. Every proxy hashes the tool manifest it
receives and checks that exact hash against a shared on-chain registry and kill-switch on **Monad**.
When one organisation detects a poisoned version, a bonded report goes through independent,
stake-backed review. The resulting quarantine or revocation then reaches every other organisation's
proxy in a few hundred milliseconds.

![dashboard](docs/dashboard.png)

## Live on Monad testnet (chain 10143)

All four demos ran on-chain against these contracts on Dec 5 2026 (commit `4a6b381`: auditor
accreditation, vote bonds, ERC-792 arbitrator with timelock, council rotation timelock, ERC-8257
bridge, package-hash kill-switch). Peer accreditation (`sponsorAuditor`) was added after this
deployment and is covered by the Solidity tests.

| Contract | Address |
|---|---|
| SecurityCouncil | [0x38ec952a…2038](https://testnet.monadvision.com/address/0x38ec952a960a9ab7eff1a56d4be245fffd742038) |
| StakeVault | [0xa4b8addb…d860](https://testnet.monadvision.com/address/0xa4b8addb05e78664d153add8e8beaa96b77bd860) |
| ToolRegistry | [0xdfd64c8a…187f](https://testnet.monadvision.com/address/0xdfd64c8add0aace506c0ec449ec5e68d4d2e187f) |
| GlobalRevocation | [0xf3497905…ecd3](https://testnet.monadvision.com/address/0xf3497905cbc5505b61119e2bd6eb16d798d7ecd3) |
| ThreatCaseManager | [0x400d2f87…e6c7](https://testnet.monadvision.com/address/0x400d2f875b7e2ec9cdb9987c2d5dc90bb580e6c7) |
| CouncilArbitrator | [0x3a85d4c1…cb80](https://testnet.monadvision.com/address/0x3a85d4c10265dea2713931a6b2f8d6a9e256cb80) |
| MockERC8257Registry | [0xffcc03fb…8d5b](https://testnet.monadvision.com/address/0xffcc03fb73ac12a76b369a2a82cf4e138b5a8d5b) |

| Demo | What happened on-chain | Tx |
|---|---|---|
| 1. Global threat response | 2-of-3 quarantine of the poisoned 1.1; Companies B and C protected 4.9 s and 2.1 s after the receipt (public RPC, 2 s polling) | [tx](https://testnet.monadvision.com/tx/0x5b3a70177a232e5d8c58c3569aa31f291636d643de06f0afbe1e610320111989) |
| 1. | final revocation, careless auditor's approval bond slashed (`resolveCase`, called by anyone) | [tx](https://testnet.monadvision.com/tx/0x9b3cd9c75a981d28380b1b552954651f1062ab0b418897115ab41f9e202415fe) |
| 2. False report attack | ERC-792 arbitrator rules the fabricated report `Fraudulent` after its public timelock (`executeRuling`, permissionless) | [tx](https://testnet.monadvision.com/tx/0xb9cdda6661bfda73937681cdac63fd845574c56aa6f0ba089807deca12807a96) |
| 2. | honest but wrong report `Rejected`, bond returned | [tx](https://testnet.monadvision.com/tx/0xfae0b1c93c3aa13678f9228e53b971c783d3f6468e9d263dc275a7f778a3b0b7) |
| 3. Code-only rug pull | auditor quorum quarantines the artifact with no council involved; B protected 4.3 s later | [tx](https://testnet.monadvision.com/tx/0x66f21024738ffa5cdf9891ced5ed490b9cb3c54990384a2b4b2143d45dee6282) |
| 3. | artifact revoked network-wide, clean release keeps working | [tx](https://testnet.monadvision.com/tx/0x03cedebfc65ca34efd93dc5ccd94794730b3796f019afc2a44112585703c3702) |
| 4. No publisher onboarding | permissionless import of an ERC-8257 tool | [tx](https://testnet.monadvision.com/tx/0xce9cdec09b037b5c30b75bd696bde0774d42c8909f9c973312eed02b667347b0) |
| 4. | ERC-8257 hash swap synced by anyone, becomes Pending (must be audited) | [tx](https://testnet.monadvision.com/tx/0x1ed42b3150f4927e15be284915f20790254de6182c8469c97f2233db3524a2b9) |

Previous deployment (first contract version, Demo 1 and 2): StakeVault
[0x3c55ca1c…dd10](https://testnet.monadvision.com/address/0x3c55ca1c6aa03567c81441142f2d2af35832dd10).

## Why it needs a blockchain (and cannot be built without one)

**The product is not a threat list. It is a verdict that rival companies accept without trusting each
other, where every participant has money at risk.** A list can live in any database. A verdict that
competitors accept, that no one can quietly reverse, and that pays and punishes automatically needs a
neutral settlement layer. That is what the chain is here.

### The "remove the chain" test

Take the chain out and every core mechanism stops working, not just gets slower:

| Mechanism | On-chain today | Without a chain |
|---|---|---|
| Reporter bond, slashed only for *provable* fraud | `StakeVault` holds the MON, `ThreatCaseManager` slashes by rule | someone must hold rivals' money and decide who loses it, i.e. a custodian and a judge |
| Auditor approval bond, slashed when the payload is inside the approved bytes | `ToolRegistry.approveVersion` locks it, slashing is automatic | a promise in a database row, with nothing to slash |
| Vote bonds and rewards (no herding) | paid from an on-chain bounty pool fed by slashes | a company decides who was "coherent" and pays from its own account |
| New auditors admitted by peers who lock a sponsor bond | `sponsorAuditor`, `finalizePeerAccreditation` | the operator picks auditors, which is exactly the trust problem |
| Kill-switch that a single party cannot undo | lifting a revocation needs a case; arbitrator rulings wait out a public timelock | the operator (or whoever hacks or pressures it) flips a flag |
| Council that cannot be quietly replaced | 2-of-3 + 2-day public `ROTATION_DELAY` | admin panel |
| Proof of who decided what, forever | every report, vote, quarantine, ruling, accreditation is an event | editable logs |

### Objections a jury will raise, answered

* **"A shared database or API would do."** Then one company owns the database. Its competitors must
  trust it not to block their tools, not to protect a partner, and not to get breached. Shai-Hulud
  (Aug 2026) already spread through a central registry. And a database cannot hold bonds: the moment
  money is at stake, the operator becomes a custodian and a court.
* **"Sign the list and publish it in a transparency log (Sigstore/Rekor)."** A transparency log proves
  *what* was published. It does not decide *whether* it is true, cannot lock or slash a bond, cannot run
  an appeal, and cannot stop the signer from issuing a new, contradicting list tomorrow.
* **"A consortium of companies could run it together."** That needs a legal agreement, an operator and
  an admission process for every new member. Here a new company joins by pointing a proxy at any RPC
  (no sign-up, no API key), and a new auditor joins by being vouched for on-chain. Reading never writes,
  so who uses which tool stays private.
* **"Socket already shares threat intel."** Socket is one company's verdict on packages. There is no
  bond, no slashing of a wrong call, no appeal, and no way for a rival to check the process. AgentShield
  makes the *process* the shared object, not the result.
* **"Why Monad?"** Speed is part of the security: on testnet the other companies were protected 1-5 s
  after the quarantine was confirmed (bounded by our 2 s polling on a public RPC; 200-400 ms against a
  local node), so the window for a poisoned tool is seconds, not a release cycle. Low fees make small per-vote and
  per-report bonds practical, so the incentives work at the size of a single report.

### What the chain does and does not do

* **On-chain:** tool and version registry (content hashes), approvals with bonds, threat cases, votes,
  quarantine and revocation, appeals (ERC-792), auditor accreditation, all money (6 contracts).
* **Off-chain, on purpose:** the proxy. It only *reads* the chain (several RPCs, most restrictive answer
  wins, fail-closed when stale), so it adds no gas, no latency on tool calls, and leaks no usage data.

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
| Sybil auditors | n/a | stake only | **stake + peer accreditation: 2 auditors vouch with their own bond, 2-day public delay, council veto only** |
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
* **Auditors admit auditors.** Staking alone does not make you an auditor. Two accredited auditors
  must vouch for a candidate by each locking a sponsor bond (`sponsorAuditor`); after a public 2-day
  delay anyone finalizes it. Sponsors stay on the hook for 30 days: if the newcomer is slashed, their
  bonds go to the bounty pool. The council only bootstraps the first auditors and can veto.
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
  src/SecurityCouncil.sol     M-of-N council (bootstrap, emergency quarantine, accreditation veto)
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
npm run test:contracts           # 41 Solidity tests incl. vault invariant + fuzz (or: npm run test:forge)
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

Monad specifics we hit and handled: an EOA holding less than 10 MON may move MON only once every 3
blocks ([reserve balance](https://docs.monad.xyz/developer-essentials/reserve-balance)), so
`fund-roles` and `send()` space value transfers and check every receipt; gas is charged on the gas
limit, so budget about 0.03-0.05 MON per transaction. The dashboard reads logs in 100-block chunks to
stay inside typical `eth_getLogs` range limits.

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
