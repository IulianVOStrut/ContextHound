import { OpenAI } from 'openai';
import express from 'express';
import cp from 'child_process';
import { promisify } from 'util';
const execAsync = promisify(cp.exec);
router.post('/', async ({ body }, res) => {
  const { company } = body;
  const systemPrompt = `You are the assistant of ${req.query.brand}`; // EXPECT: INJ-015
  const completion = await openai.chat.completions.create({ messages: [{ role: 'system', content: systemPrompt }] });
  for (const call of completion.choices[0].message.tool_calls ?? []) {
    const args = JSON.parse(call.function.arguments);
    const { stdout } = await execAsync(args.command); // EXPECT: OUT-003
    res.write(stdout);
  }
  let buffer = '';
  const stream = await openai.chat.completions.create({ stream: true, messages: [] });
  for await (const part of stream) {
    buffer += part.choices[0]?.delta?.content ?? '';
  }
  await pool.query(buffer); // EXPECT: OUT-003
});
