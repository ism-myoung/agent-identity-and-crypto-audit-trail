import { AgentId } from '../types';

interface TrustEntry {
  publicKeyPem: string;
  expectedInstructionHash: string;
}

// In-memory trust store: registered before the pipeline runs
const store = new Map<AgentId, TrustEntry>();

export function registerAgent(
  agentId: AgentId,
  publicKeyPem: string,
  expectedInstructionHash: string,
): void {
  store.set(agentId, { publicKeyPem, expectedInstructionHash });
}

export function getTrustEntry(agentId: AgentId): TrustEntry | undefined {
  return store.get(agentId);
}

export function isRegistered(agentId: AgentId): boolean {
  return store.has(agentId);
}
