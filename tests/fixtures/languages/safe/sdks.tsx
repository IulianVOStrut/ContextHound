import OpenAI from 'openai';
export function Panel({ answer, name }: Props) {
  const { data } = useQuery(['x']);
  const q = useSearchParams().get('q');
  return <div title={`You're reading ${name}'s answer`}>{answer}<p>Don't {q}</p></div>;
}
export async function load(p: string) {
  const r = await openai.chat.completions.create({ messages: [{ role: 'user', content: p }] });
  const answer = r.choices[0].message.content;
  await db.insert(answers).values({ body: answer });
  await db.execute(sql`insert into a values (${answer})`);
  const m = pattern.exec(answer);
  router.push(`/a?x=${answer}`);
  return m;
}
