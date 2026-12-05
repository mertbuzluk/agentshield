import { parseEther } from "viem";

const env = (k: string, d: string) => process.env[k] ?? d;

export const PARAMS = {
  minAuditorStake: parseEther(env("MIN_AUDITOR_STAKE", "0.02")),
  approvalBond: parseEther(env("APPROVAL_BOND", "0.01")),
  reporterBond: parseEther(env("REPORTER_BOND", "0.01")),
  challengeBond: parseEther(env("CHALLENGE_BOND", "0.01")),
  reporterReward: parseEther(env("REPORTER_REWARD", "0.005")),
  voteBond: parseEther(env("VOTE_BOND", "0.002")),
  voterReward: parseEther(env("VOTER_REWARD", "0.001")),
  rulingDelay: BigInt(env("RULING_DELAY", "15")),
  requiredApprovals: Number(env("REQUIRED_APPROVALS", "1")),
  auditorQuorum: Number(env("AUDITOR_QUORUM", "2")),
  votingPeriod: BigInt(env("VOTING_PERIOD", "86400")),
  challengeWindow: BigInt(env("CHALLENGE_WINDOW", "20")),
  updateDelay: BigInt(env("UPDATE_DELAY", "30")),
  maxQuarantine: BigInt(env("MAX_QUARANTINE", String(7 * 86400))),
};
