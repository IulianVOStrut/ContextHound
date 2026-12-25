// What the value tracker looks for in each language: where outside data, model
// output and secrets come from, and where they must not end up.
//
// Every pattern is matched against a short slice of a statement, so none of
// them can become slow on hostile input.

import type { Language } from './lexer.js';

/** Request data read through a property, an index or a superglobal. */
export const WEB_INPUT: Record<Language, RegExp> = {
  py: /\brequest\s*\.\s*(?:args|form|json|values|data|files|cookies|headers|query_params|path_params|GET|POST|COOKIES|body|get_json|get_data|stream)\b|\bsys\s*\.\s*argv\b/g,
  js: /\b(?:req|request|ctx\s*\.\s*request)\s*\.\s*(?:body|query|params|headers|cookies)\b|\b(?:req|request)\s*\.\s*(?:json|text|formData)\s*\(|\bprocess\s*\.\s*argv\b|\blocation\s*\.\s*(?:search|hash|href)\b|\bdocument\s*\.\s*cookie\b|\bsearchParams\s*\.\s*get\s*\(/g,
  go: /\b\w{1,40}\s*\.\s*(?:FormValue|PostFormValue|URL\s*\.\s*Query|PostForm|DefaultQuery|DefaultPostForm|QueryParam|Params)\s*\(|\b(?:c|ctx|gc|ginCtx)\s*\.\s*(?:Query|Param)\s*\(|\b(?:r|req|request)\s*\.\s*(?:Body|Header|Form|PostForm)\b|\bos\s*\.\s*Args\b/g,
  java: /\b(?:request|req|httpRequest|servletRequest)\s*\.\s*(?:getParameter|getParameterValues|getParameterMap|getHeader|getQueryString|getReader|getInputStream|getCookies)\s*\(/g,
  kt: /\b(?:request|req|httpRequest|servletRequest)\s*\.\s*(?:getParameter|getHeader|queryString|reader|inputStream)\b|\bcall\s*\.\s*(?:receive\w{0,20}|parameters)\b|\bcall\s*\.\s*request\s*\.\s*(?:queryParameters|headers|cookies)\b/g,
  cs: /\b(?:Request|HttpContext\s*\.\s*Request|req|request)\s*\.\s*(?:Form|Query|Headers|Cookies|Body|QueryString|RouteValues|ReadFormAsync|ReadFromJsonAsync)\b/g,
  php: /\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$request\s*->\s*(?:input|get|query|post|all|json|cookie|header|string|validated|getContent|getParsedBody|getQueryParams)\b|\$request\s*->\s*(?!(?:user|session|route|attributes|server|files|method|headers)\b)[a-z]\w{0,60}\b(?!\s*\()|\brequest\s*\(\s*(?:\)\s*->\s*(?:input|get|query|all|json)\b|['"])/g,
  rb: /\bparams\s*(?:\[|\.\s*(?:fetch|require|permit|dig)\b)|\brequest\s*\.\s*(?:body|params|query_string|headers|cookies|raw_post)\b|\bARGV\b/g,
  rs: /\benv\s*::\s*args\s*\(/g,
  swift: /\breq(?:uest)?\s*\.\s*(?:query|content|parameters|headers|body)\b/g,
};

/** Reads a request body into a variable passed by reference: `c.BindJSON(&body)`. */
export const DECODES_REQUEST = /\b(?:Body\b.{0,40}\bDecode|ShouldBind\w{0,20}|Bind(?:JSON|Query|Form|XML|Uri)?|BodyParser|QueryParser)\s*\(\s*&\s*(\w{1,60})/;

/** Route declarations whose function parameters come from the request. */
export const PY_ROUTE = /^\s*@\s*\w{1,60}\s*\.\s*(?:get|post|put|patch|delete|route|api_route|websocket)\s*\(/;
export const PY_INJECTED = /\b(?:Depends|Security|Request|Response|Session|AsyncSession|BackgroundTasks|WebSocket|Annotated)\b|^\s*(?:self|cls|request|response|db|session|settings|user|current_user)\b/;
export const REQUEST_ANNOTATION =
  /@(?:RequestParam|RequestBody|PathVariable|RequestHeader|ModelAttribute|QueryParam|FormParam|PathParam|Body|Query|Param)\b|\[\s*From(?:Body|Query|Form|Route|Header)\b|\b(?:Json|Query|Form|Path)\s*</;
export const CS_ROUTE = /\[\s*Http(?:Get|Post|Put|Patch|Delete)\b/;
export const CS_INJECTED = /\b(?:HttpContext|HttpRequest|CancellationToken|ILogger|DbContext|I[A-Z]\w{0,60})\b/;

/** Environment variables that hold a secret. Tested on `view`, where short names stay readable. */
export const SECRET_READ =
  /(?:\benviron(?:ment)?\s*(?:\[|\.\s*get\s*\()|\bgetenv\s*\(|\bGetenv\s*\(|\bgetenv\s*\(|\bGetEnvironmentVariable\s*\(|\bENV\s*(?:\[|\.\s*fetch\s*\()|\$_ENV\s*\[|\benv\s*\(|\benv\s*::\s*var\s*\()\s*["'](\w{1,80})["']|\b(?:process|import\.meta)\s*\.\s*env\s*\.\s*(\w{1,80})/g;
export const SECRET_NAME = /PASSW(?:OR)?D|PASSPHRASE|SECRET|PRIVATE_?KEY|API_?KEY|ACCESS_?KEY|TOKEN|CREDENTIAL|DATABASE_URL|CONN(?:ECTION)?_?STR/i;

/** Last name of a call that may be a model call, checked before the full pattern. */
export const MODEL_CALL_NAME = new Set([
  'create', 'parse', 'chat', 'generate', 'completion', 'acompletion', 'complete', 'acomplete', 'invoke', 'ainvoke', 'predict', 'apredict',
  'generate_content', 'generate_content_async', 'generatecontent', 'generatecontentasync', 'generatetext', 'streamtext', 'generateobject',
  'createchatcompletion', 'createcompletion', 'createmessages', 'createmessage', 'new', 'generatefromsingleprompt', 'call', 'stream', 'send_message', 'sendmessage',
  'completechat', 'completechatasync', 'completechatstreaming', 'completechatstreamingasync', 'getchatcompletions', 'getchatcompletionsasync',
  'getresponseasync', 'completeasync', 'invokepromptasync', 'getchatmessagecontentasync', 'getchatmessagecontentsasync', 'getclaudemessageasync',
  'messages', 'completions', 'ask', 'chats', 'run', 'converse', 'invoke_model', 'chatcompletion', 'prompt', 'run_sync',
]);

const MODEL_OBJECT = String.raw`(?:\w{0,30}(?:llm|model|chain|chat|gpt|claude|openai|anthropic|ollama|gemini|mistral|assistant|agent|bedrock)\w{0,30}|LLM)`;

/** A call that returns model output. Tested on the text that leads up to its `(`. */
export const MODEL_CALL = new RegExp([
  // OpenAI, Anthropic and compatible SDKs in every language: chat.completions.create, chat()->create, messages().create
  String.raw`\b(?:completions|responses|messages|chat)\s*(?:\(\s*\))?\s*(?:\.|->)\s*(?:create|parse|stream)`,
  String.raw`\b(?:Completions|Messages|Responses)\s*\.\s*New`,
  String.raw`\.\s*(?:CreateChatCompletion|CreateCompletion|CreateMessages|createChatCompletion|chatCompletion|createMessage)`,
  String.raw`\.\s*(?:CompleteChat\w{0,20}|GetChatCompletions(?:Async)?|InvokePromptAsync|GetChatMessageContents?Async|GetClaudeMessageAsync)`,
  String.raw`\b(?:generate_content(?:_async)?|generateContent|GenerateContent(?:Async)?|GenerateFromSinglePrompt|generateText|streamText|generateObject|invoke_model|converse|acompletion)`,
  String.raw`\b(?:litellm|ollama)\s*(?:\.|::)\s*(?:completion|chat|generate)`,
  // LangChainGo
  String.raw`\bchains\s*\.\s*(?:Run|Call|Predict)`, String.raw`(?<![.\w])Predict`,
  // Generic verbs only count on something named like a model.
  String.raw`\b${MODEL_OBJECT}\s*(?:\.|->)\s*(?:invoke|ainvoke|predict|apredict|generate|complete|acomplete|call|chat|stream|send_message|sendMessage|ask|prompt|GetResponseAsync|CompleteAsync|run_sync)`,
  // ruby-openai, anthropic (Ruby) and MacPaw/OpenAI (Swift)
  String.raw`(?:\bclient\s*\.\s*(?:chat|messages|completions)|\.\s*chats)`,
].map(p => `(?:${p})`).join('|').replace(/^/, '(?:').replace(/$/, String.raw`)\s*(?:<[\w, ]{0,60}>)?\s*$`), 's');

/** Spring AI: `chatClient.prompt().user(q).call()`. Tested on `call(` only. */
export const FLUENT_MODEL_CALL = /\bchatClient\b/;

/** Text that instructs a model, as opposed to a message for a person. */
export const PROMPT_TEXT =
  /\byou(?:'re| are)\s+(?:an?|the|now|helping|acting|going to|chatting|tasked)\b|\byour\s+(?:role|job|persona|goal)\s+is\b|\byour task\s+is\b|\bact as (?:an?|the)\b|\bas an? (?:ai|assistant|expert)\b|\b(?:answer|respond|reply)\s+(?:the (?:question|user|following)|only|in|with|using|as|based)\b|\b(?:summari[sz]e|translate|classify|rewrite|paraphrase|proofread|extract)\s+(?:the|this|these|any|all|it)\b|\b(?:write|generate|create)\s+an?\s+(?:\w{1,20}\s+){0,3}(?:email|essay|poem|story|summary|query|sql|script|article|post|response|reply|report|function|description)\b|\bsystem prompt\b|\bgiven the (?:following|context)\b/i;
export const PROMPT_VARIABLE = /prompt|system_?(?:message|msg|instruction)|instructions?$|persona$/i;
/** Variables that hold the system prompt even when no text is in sight. */
export const SYSTEM_PROMPT_VARIABLE = /system_?(?:prompt|message|msg|instruction)|^system$/i;

/** Calls that hand a value back unchanged or only reshape it. */
export const PASSES_THROUGH =
  /^(?:str|string|tostring|to_string|to_s|to_str|to_owned|into|as_str|as_ref|strip|lstrip|rstrip|trim\w*|chomp|lower\w*|upper\w*|tolower\w*|toupper\w*|downcase|upcase|replace\w*|sub|gsub|regsub|substring|substr|slice|split|join|concat|format\w*|sprintf|f|text|content|body|get|gettext|getstring|getcontent|dig|fetch|value|valueof|first|last|at|unwrap\w*|expect|clone|cloned|ok|some|from|await|loads|parse|parseobject|json|json_decode|jsonparse|decode|deserialize|readvalue|dedent|indent|list|array|tuple|message|extract\w*|clean\w*|remove\w*|strip\w*|get_?\w{0,20}(?:content|text|code|sql|command|query|response)\w{0,20}|shlex\.split|print_r|nl2br|stripslashes|asstring|of|listof|arrayof|aslist|orelse|getorelse|tolist|to_vec|bytes|\[\]byte|text_type|fromjson|raw|textof)$/;

/** Calls that make a value safe to use, whatever they are given. */
export const SANITISES = /saniti[sz]|escape|quote|valid|allow_?list|whitelist|encodeuri|htmlspecialchars|html_?entities|intval|parse_?int|parse_?float|redact|mask|hash|sha\d|md5|bcrypt|encrypt/i;

/** Members that say something about a value without handing over its text. */
export const HARMLESS_MEMBER =
  /^(?:length|len|size|count|isempty|is_empty|isnotempty|empty|isblank|startswith|endswith|contains|includes|has|exists|indexof|is_some|is_none|is_ok|is_err|isnullorempty|hashcode|equals)$/i;
/** Fields of a model response that are set by the provider, not by the model. */
export const RESPONSE_METADATA =
  /^(?:usage|id|model|status\w*|ok|finish_?reason|stop_?reason|role|error|err|created\w*|refusal|headers|type|name|test)$/i;

/** Adds text or items to what is already there: `sb.append(x)`, `parts.push(x)`. */
export const APPENDS = /^(?:append|appendline|appendformat|push|push_str|extend|add|writestring|concat|prepend|unshift|insert)$/i;
export const APPEND_STATEMENT =
  /^(?:(this|self)\s*\.\s*|(\$this)\s*->\s*|(@))?([\w$]{1,60})\s*(?:<<|(?:\.|->)\s*(?:append|appendline|appendformat|push|push_str|extend|add|writestring|concat|prepend|unshift|insert)\s*\()/i;

/** Calls whose text is for people or logs, not for a model. */
export const MESSAGE_CALL =
  /^(?:log\w*|print\w*|println|debug|info|warn\w*|error\w*|fatal\w*|trace|critical|exception|panic\w*|fail\w*|assert\w*|require|check|describe|it|test|echo|write\w*|puts|fprintf|eprintln|eprint|abort|notice|notify|alert|toast\w*|\w*(?:exception|error))$/i;

/** Constructors and arguments that mark text as coming from the user. */
export const USER_MESSAGE_CALL = /^(?:user|human|user_?message\w*|human_?message\w*|user_?chat_?message\w*|user_?content|from_?user\w*|new_?user_?message\w*|create_?user_?message)$/i;
export const SYSTEM_MESSAGE_CALL = /^(?:system|system_?message\w*|system_?chat_?message\w*|system_?prompt|with_?system\w*|default_?system|create_?system_?message)$/i;

export type SinkKind = 'shell' | 'code' | 'sql';

interface Sink {
  kind: SinkKind;
  /** Matched against the text that leads up to the call's `(`. */
  call: RegExp;
  /** Zero-based arguments that are dangerous. Every argument when missing. */
  args?: number[];
  /** `shell`: a list or later argument only counts when a shell runs it. */
  program?: boolean;
}

const DB = String.raw`\b\w{0,30}(?:db|database|conn|connection|cur|cursor|pool|statement|stmt|sql|sqlite|pg|mysql|mysqli|postgres|pdo|wpdb|knex|sequelize|prisma|jdbctemplate|entitymanager|duckdb|spark|session|engine|tx|transaction)\w{0,12}(?:\(\s*\))?\s*(?:\?\.|\.|->)\s*`;
const end = (p: string): RegExp => new RegExp(String.raw`(?:${p})\s*$`, 'i');

const SQL_ANY: Sink = { kind: 'sql', args: [0], call: end(`${DB}(?:execute|executemany|executescript|query|raw|exec|run|all|queryrow|executequery|executeupdate|preparestatement|prepare|createquery|createnativequery|queryforlist|queryforobject|queryformap|rawquery|\\$queryrawunsafe|\\$executerawunsafe|sql|unprepared|multi_query|get_results|select_all|exec_query|find_by_sql)`) };

export const SINKS: Record<Language, Sink[]> = {
  py: [
    { kind: 'shell', call: /\bos\s*\.\s*(?:system|popen)\s*$|\bcreate_subprocess_shell\s*$|\bsubprocess\s*\.\s*(?:getoutput|getstatusoutput)\s*$|\.\s*exec_command\s*$/, args: [0] },
    { kind: 'shell', call: /\b(?:subprocess|sp)\s*\.\s*(?:run|call|Popen|check_output|check_call)\s*$|(?<![.\w])Popen\s*$/, args: [0], program: true },
    { kind: 'code', call: /(?<![.\w])(?:eval|exec)\s*$/, args: [0] },
    SQL_ANY,
    { kind: 'sql', call: /\bexecute\s*\(\s*(?:\w{1,20}\s*\.\s*)?text\s*$/, args: [0] }, // SQLAlchemy
    { kind: 'sql', call: /\bpd\s*\.\s*read_sql(?:_query)?\s*$/, args: [0] },
  ],
  js: [
    { kind: 'shell', call: /(?<![.\w$])(?:exec|execSync|execAsync|execPromise)\s*$|\b(?:child_process|cp|childProcess)\s*\.\s*(?:exec|execSync)\s*$|\bexeca\s*\.\s*command(?:Sync)?\s*$/, args: [0] },
    { kind: 'shell', call: /(?<![.\w$])(?:spawn|spawnSync|execFile|execFileSync)\s*$|\b(?:child_process|cp|childProcess)\s*\.\s*(?:spawn|spawnSync|execFile|execFileSync)\s*$/, program: true },
    { kind: 'code', call: /(?<![.\w$])eval\s*$|\bnew\s+(?:Async)?Function\s*$|\bvm\s*\.\s*runIn\w{0,20}\s*$/ },
    SQL_ANY,
    { kind: 'sql', call: /\bclient\s*\.\s*query\s*$/, args: [0] },
  ],
  go: [
    { kind: 'shell', call: /\bexec\s*\.\s*Command\s*$/, program: true },
    { kind: 'shell', call: /\bexec\s*\.\s*CommandContext\s*$/, program: true },
    { kind: 'sql', call: end(`${DB}(?:Query|QueryRow|Exec|Raw|Prepare|Select|Get)`), args: [0] },
    { kind: 'sql', call: end(`${DB}(?:QueryContext|QueryRowContext|ExecContext|PrepareContext)`), args: [1] },
  ],
  java: [
    { kind: 'shell', call: /\bgetRuntime\s*\(\s*\)\s*\.\s*exec\s*$/ },
    { kind: 'shell', call: /\bnew\s+ProcessBuilder\s*$/, program: true },
    { kind: 'code', call: /\b\w{0,30}(?:engine|shell|interpreter)\w{0,10}\s*\.\s*(?:eval|evaluate)\s*$/i, args: [0] },
    SQL_ANY,
  ],
  kt: [
    { kind: 'shell', call: /\bgetRuntime\s*\(\s*\)\s*\.\s*exec\s*$/ },
    { kind: 'shell', call: /(?<![.\w])ProcessBuilder\s*$/, program: true },
    { kind: 'code', call: /\b\w{0,30}engine\w{0,10}\s*\.\s*eval\s*$/i, args: [0] },
    SQL_ANY,
  ],
  cs: [
    { kind: 'shell', call: /\bProcess\s*\.\s*Start\s*$|\bnew\s+ProcessStartInfo\s*$/, program: true },
    { kind: 'code', call: /\bCSharpScript\s*\.\s*\w{0,20}(?:Evaluate|Run|Create)\w{0,20}\s*(?:<[\w, ]{0,60}>)?\s*$/, args: [0] },
    { kind: 'sql', call: /\bnew\s+\w{0,20}(?:Sql|Sqlite|Npgsql|MySql|OleDb|Odbc)\w{0,10}(?:Command|DataAdapter)\s*$/i, args: [0] },
    { kind: 'sql', call: /\.\s*(?:ExecuteSqlRaw(?:Async)?|FromSqlRaw|SqlQueryRaw)\s*(?:<[\w, ]{0,60}>)?\s*$/, args: [0] },
    { kind: 'sql', call: end(`${DB}(?:Query|QueryAsync|QueryFirst\\w{0,20}|Execute|ExecuteAsync)\\s*(?:<[\\w, ]{0,60}>)?`), args: [0] },
  ],
  php: [
    { kind: 'shell', call: /(?<![>:\w$])(?:shell_exec|exec|system|passthru|popen|proc_open)\s*$/, args: [0] },
    { kind: 'code', call: /(?<![>:\w$])eval\s*$/ },
    { kind: 'sql', call: /\bmysqli_(?:query|multi_query)\s*$/, args: [1] },
    { kind: 'sql', call: /\bDB\s*::\s*(?:select|statement|raw|unprepared|insert|update|delete)\s*$/, args: [0] },
    SQL_ANY,
  ],
  rb: [
    { kind: 'shell', call: /(?<![.\w])(?:system|exec|spawn)\s*$|\bIO\s*\.\s*popen\s*$|\bOpen3\s*\.\s*\w{1,20}\s*$/, program: true },
    { kind: 'code', call: /(?<![.\w])eval\s*$|\.\s*(?:instance_eval|class_eval|module_eval)\s*$/, args: [0] },
    SQL_ANY,
    { kind: 'sql', call: /\.\s*(?:find_by_sql|select_all|exec_query)\s*$/, args: [0] },
  ],
  rs: [
    { kind: 'shell', call: /\bCommand\s*::\s*new\s*$/, args: [0] },
    { kind: 'shell', call: /\bCommand\s*::\s*new\s*\(\s*"(?:[\w/]{0,40}\/)?(?:ba|z|da)?sh"\s*\).{0,200}\.\s*args?\s*$/s },
    { kind: 'sql', call: /\bsqlx\s*::\s*(?:query|query_as|raw_sql)\s*(?:::<.{0,80}>)?\s*$/, args: [0] },
    { kind: 'sql', call: end(`${DB}(?:execute|query|query_one|query_opt|batch_execute|simple_query|prepare)`), args: [0] },
  ],
  swift: [
    { kind: 'sql', call: end(`${DB}(?:execute|query|raw|run|prepare)`), args: [0] },
  ],
};

/** Quick check on the last name before `(`: only these are worth the full patterns. */
export const SINK_NAME = /^(?:system|popen|create_subprocess_shell|getoutput|getstatusoutput|exec\w*|run\w*|call|check_output|check_call|eval\w*|command\w*|spawn\w*|function|asyncfunction|start|processbuilder|processstartinfo|evaluate\w*|createdelegate|create\w*query|shell_exec|passthru|proc_open|capture\w*|args?|new|text|\$?\w*query\w*|\$executerawunsafe|\w*sql\w*|raw|all|prepare\w*|select\w*|get|get_results|statement|unprepared|insert|update|delete|instance_eval|class_eval|module_eval|\w*dataadapter|query_as|batch_execute|simple_query|query_one|query_opt)$/i;

/** Properties that take a command line or a query. */
export const SINK_PROPERTY: Array<{ langs: Language[]; name: RegExp; kind: SinkKind; needsShell?: boolean }> = [
  { langs: ['cs'], name: /(?:^|\.)Arguments$/, kind: 'shell' },
  { langs: ['cs'], name: /(?:^|\.)CommandText$/, kind: 'sql' },
  { langs: ['swift'], name: /\.arguments$/, kind: 'shell', needsShell: true },
];

/** A shell given a command string: "bash", "-c", ... or shell=True. */
export const RUNS_SHELL = /["'](?:[\w/]{0,40}\/)?(?:(?:ba|z|da|k)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)["']|\bshell\s*[=:]\s*(?:True|true)\b/;
export const SHELL_FLAG = /["']-\w{0,3}c["']/;
