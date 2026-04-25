import {
  createHash,
  generateKeyPairSync,
  sign,
  verify,
  KeyObject,
} from 'crypto';

export interface AgentKeypair {
  privateKey: KeyObject;
  publicKeyPem: string;
}

export function generateAgentKeypair(): AgentKeypair {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }) as string,
  };
}

export function hashInstructions(systemPrompt: string): string {
  return createHash('sha256').update(systemPrompt).digest('hex');
}

// Canonical payload string — what gets signed and verified
export function buildPayload(
  agentId: string,
  instructionHash: string,
  output: string,
  timestamp: number,
): string {
  return JSON.stringify({ agentId, instructionHash, output, timestamp });
}

export function signPayload(payload: string, privateKey: KeyObject): string {
  return sign(null, Buffer.from(payload), privateKey).toString('base64');
}

export function verifySignature(
  payload: string,
  signatureB64: string,
  publicKeyPem: string,
): boolean {
  try {
    return verify(
      null,
      Buffer.from(payload),
      publicKeyPem,
      Buffer.from(signatureB64, 'base64'),
    );
  } catch {
    return false;
  }
}
