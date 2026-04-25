import { SignedEnvelope, VerifyResult, SSEEvent, AgentId } from '../types';
import { buildPayload, verifySignature } from '../crypto/keys';
import { getTrustEntry, isRegistered } from '../crypto/trustStore';

export function verifyEnvelope(
  incoming: SignedEnvelope,
  verifierId: AgentId,
  emit: (e: SSEEvent) => void,
): VerifyResult {
  emit({ type: 'verify_start', data: { verifierId, targetId: incoming.agentId } });

  const fail = (reason: string): VerifyResult => {
    const result: VerifyResult = { status: 'failed', reason };
    emit({ type: 'verify_result', data: { verifierId, targetId: incoming.agentId, ...result } });
    return result;
  };

  if (!isRegistered(incoming.agentId)) {
    return fail(`Unknown agent '${incoming.agentId}' — not in trust store`);
  }

  const entry = getTrustEntry(incoming.agentId)!;

  if (entry.publicKeyPem !== incoming.publicKeyPem) {
    return fail(
      `Public key mismatch for '${incoming.agentId}' — ` +
      'key in envelope does not match the registered key',
    );
  }

  if (entry.expectedInstructionHash !== incoming.instructionHash) {
    return fail(
      `Instruction hash mismatch for '${incoming.agentId}' — ` +
      `expected ${entry.expectedInstructionHash.substring(0, 12)}…, ` +
      `got ${incoming.instructionHash.substring(0, 12)}…`,
    );
  }

  const payload = buildPayload(
    incoming.agentId,
    incoming.instructionHash,
    incoming.output,
    incoming.timestamp,
  );

  const valid = verifySignature(payload, incoming.signature, entry.publicKeyPem);
  if (!valid) {
    return fail(
      'Ed25519 signature verification failed — ' +
      'payload was modified after signing',
    );
  }

  const result: VerifyResult = {
    status: 'passed',
    reason: 'Signature valid. Instruction hash matches. Public key registered.',
  };
  emit({ type: 'verify_result', data: { verifierId, targetId: incoming.agentId, ...result } });
  return result;
}
