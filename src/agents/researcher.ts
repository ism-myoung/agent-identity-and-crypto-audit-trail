import OpenAI from 'openai';
import { KeyObject } from 'crypto';
import { getLLMClient, getModel } from '../llm/client';
import { AgentConfig, SignedEnvelope, SSEEvent } from '../types';
import { buildPayload, signPayload } from '../crypto/keys';

export const RESEARCHER_PROMPT =
  'You are a research analyst specialising in AI agent security and identity systems. ' +
  'Analyse provided material and extract the core open problems and key technical concepts. ' +
  'Be precise. Focus on what is genuinely unsolved vs what is merely complex to implement.';

const TOOL: OpenAI.Chat.ChatCompletionTool = {
  type: 'function',
  function: {
    name: 'produce_research_summary',
    description:
      'Extract key problems and concepts from the input material and write a concise summary.',
    parameters: {
      type: 'object',
      properties: {
        key_problems: {
          type: 'array',
          items: { type: 'string' },
          description: 'Core open problems identified (3–5 items)',
        },
        key_concepts: {
          type: 'array',
          items: { type: 'string' },
          description: 'Key technical concepts relevant to the problem space (3–5 items)',
        },
        summary: {
          type: 'string',
          description: '2–3 sentence summary of the material',
        },
      },
      required: ['key_problems', 'key_concepts', 'summary'],
    },
  },
};

export interface ResearchOutput {
  key_problems: string[];
  key_concepts: string[];
  summary: string;
}

export async function runResearcher(
  config: AgentConfig,
  privateKey: KeyObject,
  task: string,
  emit: (e: SSEEvent) => void,
): Promise<SignedEnvelope> {
  emit({ type: 'agent_start', data: { agentId: config.id, agentName: config.name, step: 1 } });
  emit({ type: 'agent_llm_call', data: { agentId: config.id, model: getModel() } });

  const response = await getLLMClient().chat.completions.create({
    model: getModel(),
    messages: [
      { role: 'system', content: config.systemPrompt },
      { role: 'user', content: task },
    ],
    tools: [TOOL],
    tool_choice: { type: 'function', function: { name: 'produce_research_summary' } },
    temperature: 0,
    max_tokens: 1024,
  });

  const toolCall = response.choices[0]?.message?.tool_calls?.[0];
  if (!toolCall || toolCall.function.name !== 'produce_research_summary') {
    throw new Error('Researcher: model did not invoke produce_research_summary');
  }

  const output = toolCall.function.arguments;
  const timestamp = Date.now();
  const payload = buildPayload(config.id, config.instructionHash, output, timestamp);
  const signature = signPayload(payload, privateKey);

  emit({
    type: 'agent_output',
    data: { agentId: config.id, output: JSON.parse(output) as ResearchOutput },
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
