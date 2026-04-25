import OpenAI from 'openai';

let _client: OpenAI | null = null;

export function getLLMClient(): OpenAI {
  if (_client) return _client;
  const token = process.env.GITHUB_TOKEN;
  if (!token) throw new Error('GITHUB_TOKEN is not set in environment');
  _client = new OpenAI({
    baseURL: 'https://models.inference.ai.azure.com',
    apiKey: token,
  });
  return _client;
}

export function getModel(): string {
  return process.env.GITHUB_MODEL ?? 'gpt-4o';
}
