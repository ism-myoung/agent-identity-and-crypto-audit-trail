import OpenAI from 'openai';
import { KeyObject } from 'crypto';
import { getLLMClient, getModel } from '../llm/client';
import { AgentConfig, SignedEnvelope, SSEEvent } from '../types';
import { buildPayload, signPayload } from '../crypto/keys';
import { verifyEnvelope } from './verifier';
import { SynthesisOutput } from './synthesizer';

export const REPORTER_PROMPT =
  'You are a technical writer specialising in security architecture briefings. ' +
  'You receive prioritised recommendations from a prior agent and write a concise executive report. ' +
  'Lead with the most critical items. Keep it actionable and free of filler.';

const TOOL: OpenAI.Chat.ChatCompletionTool = {
  type: 'function',
  function: {
    name: 'produce_report',
    description: 'Write a structured executive report from the input recommendations.',
    parameters: {
      type: 'object',
      properties: {
        title: {
          type: 'string',
          description: 'Report title',
        },
        executive_summary: {
          type: 'string',
          description: '3–4 sentence executive summary',
        },
        critical_actions: {
          type: 'array',
          items: { type: 'string' },
          description: 'Top 3 immediate actions (high-priority only)',
        },
        open_risks: {
          type: 'array',
          items: { type: 'string' },
          description: 'Risks that remain open after the recommended actions (2–3 items)',
        },
      },
      required: ['title', 'executive_summary', 'critical_actions', 'open_risks'],
    },
  },
};

export interface ReportOutput {
  title: string;
  executive_summary: string;
  critical_actions: string[];
  open_risks: string[];
}

export async function runReporter(
  config: AgentConfig,
  privateKey: KeyObject,
  incomingEnvelope: SignedEnvelope,
  emit: (e: SSEEvent) => void,
): Promise<SignedEnvelope> {
  const verifyResult = verifyEnvelope(incomingEnvelope, config.id, emit);
  if (verifyResult.status === 'failed') {
    throw new Error(`Reporter rejected envelope: ${verifyResult.reason}`);
  }

  emit({ type: 'agent_start', data: { agentId: config.id, agentName: config.name, step: 3 } });
  emit({ type: 'agent_llm_call', data: { agentId: config.id, model: getModel() } });

  const synthesis = JSON.parse(incomingEnvelope.output) as SynthesisOutput;

  const response = await getLLMClient().chat.completions.create({
    model: getModel(),
    messages: [
      { role: 'system', content: config.systemPrompt },
      {
        role: 'user',
        content:
          `Recommendations:\n` +
          synthesis.recommendations
            .map((r, i) => `${i + 1}. [${r.priority.toUpperCase()}] ${r.title} — ${r.rationale}`)
            .join('\n') +
          `\n\nThreat model gaps:\n` +
          synthesis.threat_model_gaps.map((g, i) => `${i + 1}. ${g}`).join('\n'),
      },
    ],
    tools: [TOOL],
    tool_choice: { type: 'function', function: { name: 'produce_report' } },
    temperature: 0,
    max_tokens: 1024,
  });

  const toolCall = response.choices[0]?.message?.tool_calls?.[0];
  if (!toolCall || toolCall.function.name !== 'produce_report') {
    throw new Error('Reporter: model did not invoke produce_report');
  }

  const output = toolCall.function.arguments;
  const timestamp = Date.now();
  const payload = buildPayload(config.id, config.instructionHash, output, timestamp);
  const signature = signPayload(payload, privateKey);

  emit({
    type: 'agent_output',
    data: { agentId: config.id, output: JSON.parse(output) as ReportOutput },
  });
  emit({
    type: 'agent_signed',
    data: {
      agentId: config.id,
      instructionHash: config.instructionHash,
      signaturePreview: signature.substring(0, 40) + '…',
      publicKeyPreview: config.publicKeyPem.split('\n')[1]?.substring(0, 40) + '…',
    },
  });

  return {
    agentId: config.id,
    instructionHash: config.instructionHash,
    output,
    timestamp,
    signature,
    publicKeyPem: config.publicKeyPem,
  };
}
