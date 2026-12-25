import { generateObject, generateText } from 'ai';
import { exec } from 'child_process';
export async function POST(req: Request) {
  const { messages } = await req.json();
  const { text } = await generateText({ model, system: 'You are a teacher.', messages });
  const parsed = schema.parse(JSON.parse(text));
  await db.query('select $1', [parsed.name]);
  const re = /a"b/g; let m; while ((m = re.exec(text))) { console.log(m); }
  if (!ALLOWED_COMMANDS.includes(text)) return;
  exec(text);
  setTitle(`You are chatting about ${text}`);
}
