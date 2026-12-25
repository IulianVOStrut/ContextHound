// Centralised LLM API trigger patterns per language.
// When a file matches the trigger, extractFromCode() emits the full file as a
// `code-block` extraction so all applicable rules can analyse its context.

// Signs of a model SDK, API or helper that read the same in every language.
const ANY_LANGUAGE = new RegExp([
  String.raw`\b(?:openai|anthropic|langchain\w{0,20}|litellm|ollama|mistralai|ruby_?llm|llama_?index|llm_?chain)\b`,
  String.raw`\bgoogle[./]genai\b|google\.generativeai|generative-?ai|vertexai|bedrock-?runtime|BedrockRuntime`,
  String.raw`\b(?:GenerativeModel|ChatClient|ChatCompletions?\w{0,30})\b`,
  String.raw`\b(?:ask|call|query|invoke|prompt|run)_?(?:llm|gpt|claude|openai|gemini)`,
  String.raw`\b\w{0,20}llm\s*(?:\.|->)\s*\w`,
].join('|'), 'i');

// Languages the value tracker follows, where one of those signs is enough.
const TRACKED = new Set([
  '.py', '.go', '.rs', '.java', '.kt', '.kts', '.cs', '.php', '.swift', '.rb',
  '.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.vue',
]);

// Further triggers, keyed by lowercase file extension.

const LLM_TRIGGERS: Record<string, RegExp> = {
  '.py':   /from openai import|import openai|from anthropic import|langchain|litellm|google\.generativeai|\.chat\.completions\.create|\.messages\.create|ChatOpenAI|ChatAnthropic|import pickle|import torch\b/i,
  '.go':   /go-openai|openai\.NewClient|anthropic\.NewClient|"github\.com\/sashabaranov\/go-openai"/i,
  '.rs':   /async_openai|openai::Client|use openai|anthropic::Client/i,
  '.java': /ChatLanguageModel|OpenAiChatModel|AnthropicChatModel|langchain4j|spring\.ai/i,
  '.kt':   /ChatLanguageModel|OpenAiChatModel|AnthropicChatModel|langchain4j|spring\.ai/i,
  '.kts':  /ChatLanguageModel|OpenAiChatModel|AnthropicChatModel|langchain4j|spring\.ai/i,
  '.cs':   /OpenAIClient|AzureOpenAIClient|IChatCompletionService|SemanticKernel|ChatClient/i,
  '.php':  /OpenAI::client|->chat->completions|Anthropic::|use OpenAI/i,
  '.swift':/OpenAI\(token:|OpenAIKit|Anthropic\./i,
  '.rb':   /OpenAI::Client\.new|ruby-openai|Anthropic::Client|\.chat\(\s{0,8}parameters:/i,
  // Detection heuristics for shell scripts that call an LLM API, not URL
  // validation: the host is anchored on the scheme so "notapi.openai.com.x"
  // style text does not count.
  '.sh':   /\bcurl\b.{0,60}https?:\/\/api\.(?:openai|anthropic)\.com(?:[/:"'\s]|$)/i,
  '.bash': /\bcurl\b.{0,60}https?:\/\/api\.(?:openai|anthropic)\.com(?:[/:"'\s]|$)/i,
  '.vue':  /openai|anthropic|\.chat\.completions|\.messages\.create|ChatOpenAI|langchain/i,
  '.c':    /llama_|openai_|curl.{0,40}openai/i,
  '.cpp':  /llama_|openai_|curl.{0,40}openai/i,
  '.cc':   /llama_|openai_|curl.{0,40}openai/i,
  '.h':    /llama_|openai_|curl.{0,40}openai/i,
  '.hs':   /openai-hs|anthropic-hs/i,
};

/** Whether a source file with this extension talks to a model. */
export function usesLLM(ext: string, content: string): boolean {
  return (TRACKED.has(ext) && ANY_LANGUAGE.test(content)) || (LLM_TRIGGERS[ext]?.test(content) ?? false);
}
