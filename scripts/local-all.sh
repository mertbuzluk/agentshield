#!/usr/bin/env bash
# One-shot local run: chain + deploy + demo MCP server + setup + 3 proxies (+ dashboard).
# Then run `npm run demo1` and `npm run demo2` in another terminal (DEMO_PAUSE=1 for live pacing).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p logs
trap 'kill 0' EXIT
npx hardhat node > logs/chain.log 2>&1 &
sleep 6
npx tsx scripts/deploy.ts
npx tsx demo-server/server.ts 2>&1 | sed -u 's/^/[server] /' &
sleep 3
npx tsx scripts/setup.ts
npx tsx scripts/proxies.ts &
npm --prefix dashboard run dev > logs/dashboard.log 2>&1 &
sleep 4
echo
echo "Ready. Dashboard: http://localhost:5173   Now run: npm run demo1  (then npm run demo2)"
wait
