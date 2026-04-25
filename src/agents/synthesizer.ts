import OpenAI from 'openai';
import { KeyObject } from 'crypto';
import { getLLMClient, getModel } from '../llm/client';
import { AgentConfig, SignedEnvelope, SSEEvent } from '../types';
import { buildPayload, signPayload } from '../crypto/keys';
import { verifyEnvelope } from './verifier';
import { ResearchOutput } from './researcher';

export const SYNTHESIZER_PROMPT =
  'You are a security architect specialising in AI agent infrastructure. ' +
  'You receive a research summary from a prior agent and produce concrete, prioritised recommendations. ' +
  'Focus on what is implementable today vs what requires future research. ' +
  'Be specific about threat model gaps.';

const TOOL: OpenAI.Chat.ChatCompletionTool = {
  type: 'function',
  function: {
    name: 'produce_synthesis',
    description: 'Produce actionable recommendations and identify threat model gaps.',
    parameters: {
      type: 'object',
      properties: {
        recommendations: {
          type: 'array',
          description: 'Concrete recommendations (3–4 items)',
          items: {
            type: 'object',
            properties: {
              title: { type: 'string' },
              rationale: { type: 'string' },
              priority: { type: 'string', enum: ['high', 'medium', 'low'] },
            },
            required: ['title', 'rationale', 'priority'],
          },
        },
        threat_model_gaps: {
          type: 'array',
          items: { type: 'string' },
          description: 'Gaps in the current threat model (2–3 items)',
        },
      },
      required: ['recommendations', 'threat_model_gaps'],
    },
  },
};

export interface SynthesisOutput {
  recommendations: Array<{ title: string; rationale: string; priority: string }>;
  threat_model_gaps: string[];
}

export async function runSynthesizer(
  config: AgentConfig,
  privateKey: KeyObject,
  incomingEnvelope: SignedEnvelope,
  emit: (e: SSEEvent) => void,
): Promise<SignedEnvelope> {
  const verifyResult = verifyEnvelope(incomingEnvelope, config.id, emit);
  if (verifyResult.status === 'failed') {
    throw new Error(`Synthesizer rejected envelope: ${verifyResult.reason}`);
  }

  emit({ type: 'agent_start', data: { agentId: config.id, agentName: config.name, step: 2 } });
  emit({ type: 'agent_llm_call', data: { agentId: config.id, model: getModel() } });

  const research = JSON.parse(incomingEnvelope.output) as ResearchOutput;

  const response = await getLLMClient().chat.completions.create({
    model: getModel(),
    messages: [
      { role: 'system', content: config.systemPrompt },
      {
        role: 'user',
        content:
          `Research summary:\n${research.summary}\n\n` +
          `Key problems:\n${research.key_problems.map((p, i) => `${i + 1}. ${p}`).join('\n')}\n\n` +
          `Key concepts:\n${research.key_concepts.map((c, i) => `${i + 1}. ${c}`).join('\n')}`,
      },
    ],
    tools: [TOOL],
    tool_choice: { type: 'function', function: { name: 'produce_synthesis' } },
    temperature: 0,
    max_tokens: 1024,
  });

  const toolCall = response.choices[0]?.message?.tool_calls?.[0];
  if (!toolCall || toolCall.function.name !== 'produce_synthesis') {
    throw new Error('Synthesizer: model did not invoke produce_synthesis');
  }

  const output = toolCall.function.arguments;
  const timestamp = Date.now();
  const payload = buildPayload(config.id, config.instructionHash, output, timestamp);
  const signature = signPayload(payload, privateKey);

  emit({
    type: 'agent_output',
    data: { agentId: config.id, output: JSON.parse(output) as SynthesisOutput },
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
