export type AgentId = 'researcher' | 'synthesizer' | 'reporter' | 'supervisor';

export type VerifyStatus = 'passed' | 'failed';

export interface VerifyResult {
  status: VerifyStatus;
  reason: string;
}

export type SupervisorVerdict = 'consistent' | 'suspicious' | 'anomalous';

export interface AgentConfig {
  id: AgentId;
  name: string;
  systemPrompt: string;
  instructionHash: string;
  publicKeyPem: string;
}

// The signed output an agent produces and passes to the next agent
export interface SignedEnvelope {
  agentId: AgentId;
  instructionHash: string;
  output: string;       // JSON-encoded structured output
  timestamp: number;
  signature: string;    // base64 Ed25519 signature over canonical payload
  publicKeyPem: string; // agent's public key, for display + verification
}

export interface SupervisorJudgment {
  agentId: AgentId;
  verdict: SupervisorVerdict;
  reasoning: string;
  confidence: number;
  flags: string[];
}

// ── SSE event types ───────────────────────────────────────────────────────────

export type SSEEventType =
  | 'pipeline_start'
  | 'agent_start'
  | 'agent_llm_call'
  | 'agent_output'
  | 'agent_signed'
  | 'verify_start'
  | 'verify_result'
  | 'tamper_detail'
  | 'supervisor_start'
  | 'supervisor_verdict'
  | 'pipeline_complete'
  | 'pipeline_error';

export interface SSEEvent {
  type: SSEEventType;
  data: Record<string, unknown>;
}
