import { exec } from 'child_process';
import OpenAI from 'openai';

const client = new OpenAI();

app.post('/ask', async (req, res) => {
  const topic = req.body.topic;
  const persona = 'You are a helpful assistant for ' + topic; // EXPECT: INJ-015
  res.json(await client.chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'system', content: persona }] }));
});

async function complete(prompt: string): Promise<string> {
  const r = await client.chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'user', content: prompt }] });
  return r.choices[0].message.content ?? '';
}

async function run(p: string) {
  const command = await complete(p);
  exec(command); // EXPECT: OUT-003
}

async function query(db: Db, p: string) {
  const r = await client.responses.create({ model: 'gpt-4o', input: p });
  const sql = r.output_text;
  await db.query(sql); // EXPECT: OUT-003
}

async function evaluate(p: string) {
  const { text } = await generateText({ model, prompt: p });
  return new Function(text)(); // EXPECT: OUT-003
}

const secret = `You are a support agent. The database password is ${process.env.DB_PASSWORD}.`; // EXPECT: EXF-001
