import { analyzeFlows } from '../src/rules/flow/analyze';
import type { Language } from '../src/rules/flow/lexer';

describe('hostile input', () => {
  // See redos.test.ts. A linear scan needs a few dozen milliseconds for these; the
  // quadratic ones found while writing the tracker needed 2 to 7 seconds.
  const TOKENS = ['(', '[', '{', '"', 'f"{x', '"#{', '<<EOT\n', 'x\n', 'a = b(c(', 'chatClient.prompt()', 'def f(x)\n', 'function f(x){', 'x += "you are " + x\n', '"a" \n', 'env["A"] \n'];
  for (const lang of ['py', 'js', 'go', 'java', 'kt', 'cs', 'php', 'rb', 'rs', 'swift'] as Language[]) {
    it(`${lang} takes linear time`, () => {
      const slow: string[] = [];
      for (const token of TOKENS) {
        const text = `${lang === 'php' ? '<?php ' : ''}x = req.body.a; ${token.repeat(Math.ceil(60_000 / token.length))}`;
        const t0 = Date.now();
        analyzeFlows(text, lang);
        const ms = Date.now() - t0;
        if (ms > 750) slow.push(`${JSON.stringify(token)}: ${ms}ms`);
      }
      expect(slow).toEqual([]);
    }, 30_000);
  }
});
