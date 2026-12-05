// Runs another script with NETWORK=monad-testnet on any OS:  tsx scripts/with-testnet.ts demo1
process.env.NETWORK = "monad-testnet";
process.env.AGENTSHIELD_DEPLOYMENT ??= "deployments/monad-testnet.json";
await import(`./${process.argv[2]}.ts`);
