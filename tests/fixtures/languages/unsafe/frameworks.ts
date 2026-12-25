import Anthropic from '@anthropic-ai/sdk';
import { spawn, execSync } from 'node:child_process';
import { generateText } from 'ai';
const anthropic = new Anthropic();
export async function POST(req: Request) {
  const { topic, level } = await req.json();
  const system = ['You are a teacher.', `Teach ${topic}.`].join('\n'); // EXPECT: INJ-015
  const persona = `You are a teacher of ${level} students.`; // EXPECT: INJ-015
  const msg = await anthropic.messages.create({ model: 'claude', max_tokens: 5, system: persona, messages: [] });
  const block = msg.content[0];
  const script = block.type === 'text' ? block.text : '';
  execSync(script, { stdio: 'inherit' }); // EXPECT: OUT-003
  spawn('bash', ['-c', script]); // EXPECT: OUT-003
  return Response.json(system);
}
export const askDb = async (q: string) => {
  const result = await generateText({ model, prompt: q });
  const sql = result.text.replace(/```sql|```/g, '').trim();
  return prisma.$queryRawUnsafe(sql); // EXPECT: OUT-003
};
export class Runner {
  private async complete(p: string): Promise<string> {
    const r = await this.openai.chat.completions.create({ messages: [{ role: 'user', content: p }] });
    return r.choices[0]?.message?.content?.trim() ?? '';
  }
  async go() {
    const code = await this.complete('write js');
    eval(code); // EXPECT: OUT-003
  }
}
