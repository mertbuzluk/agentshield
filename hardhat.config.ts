import { fileURLToPath } from "node:url";
import { defineConfig } from "hardhat/config";

// Hardhat 3 is used here only as a forge-compatible Solidity test runner and local node.
// The canonical toolchain is Foundry: `cd contracts && forge test`.
export default defineConfig({
  solidity: {
    version: "0.8.28",
    // solc-js from npm, so no compiler download is needed (works behind strict egress)
    path: fileURLToPath(new URL("./node_modules/solc/soljson.js", import.meta.url)),
    settings: { optimizer: { enabled: true, runs: 200 }, evmVersion: "cancun" },
  },
  paths: {
    sources: "contracts/src",
    tests: { solidity: "contracts/test" },
    cache: "cache/hardhat",
    artifacts: "artifacts",
  },
});
