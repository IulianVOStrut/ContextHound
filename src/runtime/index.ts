import { runInspect, evaluateBlocked, strongestAction, DEFAULT_GUARD_POLICY } from './inspect.js';
import { runOutputInspect, defaultExtractOutput } from './output.js';
import { HoundBlockedError } from './types.js';
import type { RuntimeMessage, InspectResult, GuardConfig } from './types.js';
export { HoundBlockedError } from './types.js';
export { RUNTIME_DEFAULT_RULES, DEFAULT_GUARD_POLICY, extractText, messageText } from './inspect.js';
export { OUTPUT_CHECKS, defaultExtractOutput, outputUrls, urlData, promptLeakWindows } from './output.js';
export type {
  RuntimeMessage,
  ContentPart,
  RuntimeToolCall,
  RuntimeFinding,
  GuardAction,
  GuardPolicy,
  InspectResult,
  GuardConfig,
  OutputGuardOptions,
} from './types.js';

export interface HoundGuard {
  /**
   * Inspect a message array. Returns findings and score without taking any
   * action: the caller decides what to do with the result.
   */
  inspect(messages: RuntimeMessage[]): InspectResult;

  /**
   * Inspect what a model returned: a string or an SDK result object. `context`
   * is the messages it answered, used to spot a leaked system prompt.
   */
  inspectOutput(output: unknown, context?: RuntimeMessage[]): InspectResult;

  /**
   * Wrap an async LLM call. Inspects `messages` before calling `fn`, then the
   * value `fn` returns (unless `output.enabled` is false). Throws
   * `HoundBlockedError` if the policy blocks either. Returns the call result
   * unmodified on pass.
   */
  wrap<T>(messages: RuntimeMessage[], fn: () => Promise<T>): Promise<T>;
}

/**
 * Create a reusable guard instance.
 *
 * @example
 * ```ts
 * import { createGuard } from 'context-hound/runtime';
 *
 * const guard = createGuard({ policy: { critical: 'block', high: 'warn' } });
 *
 * // Standalone inspection
 * const result = guard.inspect(messages);
 *
 * // Wrapped call: throws HoundBlockedError if blocked
 * const response = await guard.wrap(messages, () =>
 *   openai.chat.completions.create({ model: 'gpt-4o', messages })
 * );
 * ```
 */
export function createGuard(config: GuardConfig = {}): HoundGuard {
  const languageHint = config.languageHint ?? 'ts';
  const { onInspect, onBlock, extraRules } = config;
  // No policy means the secure default, not "never block".
  const policy = config.policy ?? DEFAULT_GUARD_POLICY;

  function inspect(messages: RuntimeMessage[]): InspectResult {
    const start = Date.now();
    const { findings, score, scoreLabel } = runInspect(
      messages,
      policy,
      languageHint,
      extraRules,
    );
    const blocked = evaluateBlocked(findings, score, policy);
    const durationMs = Date.now() - start;

    const result: InspectResult = { stage: 'input', findings, score, scoreLabel, blocked, action: strongestAction(findings, blocked, policy), durationMs };

    onInspect?.(result, messages);
    if (blocked) onBlock?.(result, messages);

    return result;
  }

  const outputOptions = config.output ?? {};
  const outputPolicy = outputOptions.policy ?? policy;

  function inspectOutput(output: unknown, context: RuntimeMessage[] = []): InspectResult {
    const start = Date.now();
    const text = typeof output === 'string' ? output : (outputOptions.extract ?? defaultExtractOutput)(output) ?? '';
    const { findings, score, scoreLabel } = runOutputInspect(text, context, outputOptions, outputPolicy);
    const blocked = evaluateBlocked(findings, score, outputPolicy);
    const result: InspectResult = {
      stage: 'output', findings, score, scoreLabel, blocked,
      action: strongestAction(findings, blocked, outputPolicy), durationMs: Date.now() - start,
    };
    onInspect?.(result, context);
    if (blocked) onBlock?.(result, context);
    return result;
  }

  async function wrap<T>(
    messages: RuntimeMessage[],
    fn: () => Promise<T>,
  ): Promise<T> {
    const result = inspect(messages);
    if (result.blocked) {
      throw new HoundBlockedError(result, messages);
    }
    const value = await fn();
    if (outputOptions.enabled !== false) {
      const text = (outputOptions.extract ?? defaultExtractOutput)(value);
      if (text) {
        const out = inspectOutput(text, messages);
        if (out.blocked) throw new HoundBlockedError(out, messages);
      }
    }
    return value;
  }

  return { inspect, inspectOutput, wrap };
}
