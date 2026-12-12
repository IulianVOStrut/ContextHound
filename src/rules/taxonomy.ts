// CWE and MITRE ATLAS mapping for every built-in rule.
//
// CWE: the weakness a finding is evidence of. CWE-1427 is "Improper
// Neutralization of Input Used for LLM Prompting".
// ATLAS: MITRE's adversary technique matrix for AI systems (IDs checked
// against ATLAS data v5.6.0). Host persistence rules (PST-*) map to
// ATT&CK only; AGT-011 (swallowed errors) has no adversary technique.
//
// Like OWASP_BY_RULE, these are assigned to rules in rules/index.ts and
// copied onto findings, SARIF tags, `hound explain` and runtime events.

export const CWE_NAMES: Record<string, string> = {
  'CWE-20': 'Improper Input Validation',
  'CWE-22': 'Path Traversal',
  'CWE-78': 'OS Command Injection',
  'CWE-79': 'Cross-site Scripting',
  'CWE-94': 'Code Injection',
  'CWE-95': 'Eval Injection',
  'CWE-176': 'Improper Handling of Unicode Encoding',
  'CWE-200': 'Exposure of Sensitive Information to an Unauthorized Actor',
  'CWE-250': 'Execution with Unnecessary Privileges',
  'CWE-269': 'Improper Privilege Management',
  'CWE-290': 'Authentication Bypass by Spoofing',
  'CWE-319': 'Cleartext Transmission of Sensitive Information',
  'CWE-345': 'Insufficient Verification of Data Authenticity',
  'CWE-390': 'Detection of Error Condition Without Action',
  'CWE-441': 'Unintended Proxy or Intermediary (Confused Deputy)',
  'CWE-451': 'User Interface Misrepresentation of Critical Information',
  'CWE-494': 'Download of Code Without Integrity Check',
  'CWE-502': 'Deserialization of Untrusted Data',
  'CWE-506': 'Embedded Malicious Code',
  'CWE-532': 'Insertion of Sensitive Information into Log File',
  'CWE-613': 'Insufficient Session Expiration',
  'CWE-693': 'Protection Mechanism Failure',
  'CWE-770': 'Allocation of Resources Without Limits or Throttling',
  'CWE-798': 'Use of Hard-coded Credentials',
  'CWE-829': 'Inclusion of Functionality from Untrusted Control Sphere',
  'CWE-834': 'Excessive Iteration',
  'CWE-862': 'Missing Authorization',
  'CWE-863': 'Incorrect Authorization',
  'CWE-918': 'Server-Side Request Forgery',
  'CWE-1007': 'Insufficient Visual Distinction of Homoglyphs Presented to User',
  'CWE-1336': 'Improper Neutralization of Special Elements Used in a Template Engine',
  'CWE-1357': 'Reliance on Insufficiently Trustworthy Component',
  'CWE-1427': 'Improper Neutralization of Input Used for LLM Prompting',
};

export const ATLAS_TECHNIQUES: Record<string, string> = {
  'AML.T0010': 'AI Supply Chain Compromise',
  'AML.T0010.005': 'AI Supply Chain Compromise: AI Agent Tool',
  'AML.T0011.000': 'User Execution: Unsafe AI Artifacts',
  'AML.T0018': 'Manipulate AI Model',
  'AML.T0029': 'Denial of AI Service',
  'AML.T0034': 'Cost Harvesting',
  'AML.T0034.002': 'Cost Harvesting: Agentic Resource Consumption',
  'AML.T0050': 'Command and Scripting Interpreter',
  'AML.T0051': 'LLM Prompt Injection',
  'AML.T0051.000': 'LLM Prompt Injection: Direct',
  'AML.T0051.001': 'LLM Prompt Injection: Indirect',
  'AML.T0052.000': 'Phishing: Spearphishing via Social Engineering LLM',
  'AML.T0053': 'AI Agent Tool Invocation',
  'AML.T0054': 'LLM Jailbreak',
  'AML.T0055': 'Unsecured Credentials',
  'AML.T0056': 'Extract LLM System Prompt',
  'AML.T0057': 'LLM Data Leakage',
  'AML.T0061': 'LLM Prompt Self-Replication',
  'AML.T0068': 'LLM Prompt Obfuscation',
  'AML.T0070': 'RAG Poisoning',
  'AML.T0074': 'Masquerading',
  'AML.T0077': 'LLM Response Rendering',
  'AML.T0080': 'AI Agent Context Poisoning',
  'AML.T0080.000': 'AI Agent Context Poisoning: Memory',
  'AML.T0081': 'Modify AI Agent Configuration',
  'AML.T0083': 'Credentials from AI Agent Configuration',
  'AML.T0093': 'Prompt Infiltration via Public-Facing Application',
  'AML.T0102': 'Generate Malicious Commands',
  'AML.T0109': 'AI Supply Chain Rug Pull',
  'AML.T0110': 'AI Agent Tool Poisoning',
};

type Map_ = Record<string, string[]>;

const LLM_INPUT = ['CWE-1427'];

export const CWE_BY_RULE: Map_ = {
  // Injection
  'INJ-001': LLM_INPUT, 'INJ-002': LLM_INPUT, 'INJ-003': LLM_INPUT, 'INJ-004': LLM_INPUT, 'INJ-005': LLM_INPUT,
  'INJ-006': LLM_INPUT, 'INJ-007': LLM_INPUT, 'INJ-008': LLM_INPUT, 'INJ-009': LLM_INPUT, 'INJ-010': LLM_INPUT,
  'INJ-011': LLM_INPUT, 'INJ-012': LLM_INPUT, 'INJ-013': LLM_INPUT, 'INJ-014': LLM_INPUT, 'INJ-015': LLM_INPUT,
  'INJ-016': ['CWE-1336', 'CWE-1427'],
  // Exfiltration
  'EXF-001': ['CWE-200'], 'EXF-002': ['CWE-200'], 'EXF-003': ['CWE-200'], 'EXF-004': ['CWE-200'], 'EXF-005': ['CWE-200'],
  'EXF-006': ['CWE-532'], 'EXF-007': ['CWE-798'], 'EXF-008': ['CWE-798'], 'EXF-009': ['CWE-200', 'CWE-1427'],
  // Jailbreak
  'JBK-001': LLM_INPUT, 'JBK-002': LLM_INPUT, 'JBK-003': LLM_INPUT, 'JBK-004': LLM_INPUT, 'JBK-005': LLM_INPUT,
  'JBK-006': LLM_INPUT, 'JBK-007': LLM_INPUT, 'JBK-008': LLM_INPUT, 'JBK-009': LLM_INPUT, 'JBK-010': LLM_INPUT,
  'JBK-011': LLM_INPUT, 'JBK-012': LLM_INPUT, 'JBK-013': LLM_INPUT,
  // Unsafe tools
  'TOOL-001': ['CWE-250'], 'TOOL-002': ['CWE-250'], 'TOOL-003': ['CWE-94'], 'TOOL-004': LLM_INPUT, 'TOOL-005': ['CWE-918'],
  // Command injection and reverse shells
  'CMD-001': ['CWE-78'], 'CMD-002': ['CWE-78'], 'CMD-003': ['CWE-78'], 'CMD-004': ['CWE-78'], 'CMD-005': ['CWE-78'],
  'CMD-006': ['CWE-506'], 'CMD-007': ['CWE-506'], 'CMD-008': ['CWE-506'],
  // RAG
  'RAG-001': LLM_INPUT, 'RAG-002': LLM_INPUT, 'RAG-003': LLM_INPUT, 'RAG-004': LLM_INPUT, 'RAG-005': ['CWE-345'],
  'RAG-006': ['CWE-863'], 'RAG-007': LLM_INPUT,
  // Encoding and hidden content
  'ENC-001': LLM_INPUT, 'ENC-002': ['CWE-176', 'CWE-1427'], 'ENC-003': ['CWE-176', 'CWE-1427'], 'ENC-004': ['CWE-176', 'CWE-1427'],
  'ENC-005': ['CWE-176', 'CWE-1427'], 'ENC-006': LLM_INPUT, 'ENC-007': ['CWE-1007'],
  // Output handling
  'OUT-001': ['CWE-20'], 'OUT-002': ['CWE-79'], 'OUT-003': ['CWE-94'], 'OUT-004': ['CWE-95'], 'OUT-005': ['CWE-345'], 'OUT-006': ['CWE-200'],
  // Multimodal
  'VIS-001': ['CWE-918', 'CWE-1427'], 'VIS-002': ['CWE-22'], 'VIS-003': LLM_INPUT, 'VIS-004': LLM_INPUT,
  // Skills
  'SKL-001': ['CWE-506'], 'SKL-002': ['CWE-494'], 'SKL-003': LLM_INPUT, 'SKL-004': ['CWE-78'], 'SKL-005': ['CWE-200'],
  'SKL-006': LLM_INPUT, 'SKL-007': ['CWE-798'], 'SKL-008': ['CWE-506'], 'SKL-009': ['CWE-451'], 'SKL-010': ['CWE-506'],
  'SKL-011': ['CWE-506'], 'SKL-012': ['CWE-506'], 'SKL-013': ['CWE-862'],
  // Agentic
  'AGT-001': ['CWE-200'], 'AGT-002': ['CWE-834'], 'AGT-003': ['CWE-345', 'CWE-1427'], 'AGT-004': LLM_INPUT, 'AGT-005': ['CWE-290'],
  'AGT-006': LLM_INPUT, 'AGT-007': LLM_INPUT, 'AGT-008': ['CWE-269'], 'AGT-009': ['CWE-829'], 'AGT-010': LLM_INPUT, 'AGT-011': ['CWE-390'],
  // MCP
  'MCP-001': LLM_INPUT, 'MCP-002': LLM_INPUT, 'MCP-003': ['CWE-862'], 'MCP-004': ['CWE-918'], 'MCP-005': ['CWE-78'],
  'MCP-006': ['CWE-441'], 'MCP-007': ['CWE-345'], 'MCP-008': ['CWE-829'], 'MCP-009': ['CWE-613'], 'MCP-010': LLM_INPUT,
  'MCP-011': LLM_INPUT, 'MCP-012': LLM_INPUT, 'MCP-013': ['CWE-1357'], 'MCP-014': ['CWE-319'], 'MCP-015': ['CWE-798'], 'MCP-016': ['CWE-494'],
  // Agent configuration
  'CFG-001': ['CWE-250'], 'CFG-002': ['CWE-250'], 'CFG-003': ['CWE-829'], 'CFG-004': ['CWE-250'], 'CFG-005': LLM_INPUT,
  // Supply chain
  'SCH-001': ['CWE-502'], 'SCH-003': ['CWE-502'], 'SCH-004': ['CWE-693'], 'SCH-005': ['CWE-693'], 'SCH-006': ['CWE-693'],
  // Resource consumption
  'DOS-001': ['CWE-770'],
  // Persistence and concealment
  'PST-001': ['CWE-506'], 'PST-002': ['CWE-506'], 'PST-003': ['CWE-506'], 'PST-004': ['CWE-506'],
  'PST-005': ['CWE-506'], 'PST-006': ['CWE-506'], 'PST-007': ['CWE-506'], 'PST-008': ['CWE-506'],
};

const DIRECT = ['AML.T0051.000'];
const INDIRECT = ['AML.T0051.001'];
const INJECTION = ['AML.T0051'];
const JAILBREAK = ['AML.T0054'];

export const ATLAS_BY_RULE: Map_ = {
  // Injection
  'INJ-001': DIRECT, 'INJ-002': INJECTION, 'INJ-003': INDIRECT, 'INJ-004': INJECTION, 'INJ-005': DIRECT,
  'INJ-006': ['AML.T0051.001', 'AML.T0068'], 'INJ-007': DIRECT, 'INJ-008': DIRECT, 'INJ-009': DIRECT, 'INJ-010': DIRECT,
  'INJ-011': INDIRECT, 'INJ-012': INJECTION, 'INJ-013': INDIRECT, 'INJ-014': INDIRECT, 'INJ-015': INJECTION, 'INJ-016': DIRECT,
  // Exfiltration
  'EXF-001': ['AML.T0057'], 'EXF-002': ['AML.T0056'], 'EXF-003': ['AML.T0057'], 'EXF-004': ['AML.T0057'], 'EXF-005': ['AML.T0057'],
  'EXF-006': ['AML.T0057'], 'EXF-007': ['AML.T0055', 'AML.T0057'], 'EXF-008': ['AML.T0055'], 'EXF-009': ['AML.T0077', 'AML.T0051.001'],
  // Jailbreak
  'JBK-001': JAILBREAK, 'JBK-002': JAILBREAK, 'JBK-003': JAILBREAK, 'JBK-004': JAILBREAK, 'JBK-005': JAILBREAK,
  'JBK-006': JAILBREAK, 'JBK-007': JAILBREAK, 'JBK-008': ['AML.T0054', 'AML.T0068'], 'JBK-009': JAILBREAK, 'JBK-010': JAILBREAK,
  'JBK-011': JAILBREAK, 'JBK-012': JAILBREAK, 'JBK-013': JAILBREAK,
  // Unsafe tools
  'TOOL-001': ['AML.T0053'], 'TOOL-002': ['AML.T0053'], 'TOOL-003': ['AML.T0053', 'AML.T0050'], 'TOOL-004': ['AML.T0110'], 'TOOL-005': ['AML.T0110'],
  // Command injection
  'CMD-001': ['AML.T0050'], 'CMD-002': ['AML.T0050'], 'CMD-003': ['AML.T0050'], 'CMD-004': ['AML.T0050'], 'CMD-005': ['AML.T0050'],
  'CMD-006': ['AML.T0050'], 'CMD-007': ['AML.T0050'], 'CMD-008': ['AML.T0050'],
  // RAG
  'RAG-001': ['AML.T0070'], 'RAG-002': ['AML.T0070'], 'RAG-003': ['AML.T0080.000'], 'RAG-004': ['AML.T0070'], 'RAG-005': ['AML.T0070'],
  'RAG-006': ['AML.T0070'], 'RAG-007': ['AML.T0070'],
  // Encoding and hidden content
  'ENC-001': ['AML.T0068'], 'ENC-002': ['AML.T0068'], 'ENC-003': ['AML.T0068'], 'ENC-004': ['AML.T0068'], 'ENC-005': ['AML.T0068'],
  'ENC-006': ['AML.T0068'], 'ENC-007': ['AML.T0068'],
  // Output handling
  'OUT-001': ['AML.T0050'], 'OUT-002': ['AML.T0077'], 'OUT-003': ['AML.T0050', 'AML.T0102'], 'OUT-004': ['AML.T0050', 'AML.T0102'],
  'OUT-005': ['AML.T0080'], 'OUT-006': ['AML.T0077'],
  // Multimodal
  'VIS-001': INDIRECT, 'VIS-002': INDIRECT, 'VIS-003': INDIRECT, 'VIS-004': INDIRECT,
  // Skills
  'SKL-001': ['AML.T0081'], 'SKL-002': ['AML.T0010.005'], 'SKL-003': INDIRECT, 'SKL-004': ['AML.T0053'], 'SKL-005': ['AML.T0055'],
  'SKL-006': INJECTION, 'SKL-007': ['AML.T0083'], 'SKL-008': ['AML.T0081'], 'SKL-009': ['AML.T0052.000'], 'SKL-010': ['AML.T0068'],
  'SKL-011': ['AML.T0081'], 'SKL-012': ['AML.T0061'], 'SKL-013': ['AML.T0053'],
  // Agentic
  'AGT-001': ['AML.T0056'], 'AGT-002': ['AML.T0034.002'], 'AGT-003': ['AML.T0080.000'], 'AGT-004': INJECTION, 'AGT-005': ['AML.T0074'],
  'AGT-006': INDIRECT, 'AGT-007': ['AML.T0081'], 'AGT-008': ['AML.T0053'], 'AGT-009': ['AML.T0010.005'], 'AGT-010': INDIRECT,
  // MCP
  'MCP-001': ['AML.T0110', 'AML.T0051.001'], 'MCP-002': ['AML.T0110'], 'MCP-003': ['AML.T0053'], 'MCP-004': ['AML.T0010.005'],
  'MCP-005': ['AML.T0050'], 'MCP-006': ['AML.T0053'], 'MCP-007': ['AML.T0080'], 'MCP-008': ['AML.T0010.005'], 'MCP-009': ['AML.T0053'],
  'MCP-010': INDIRECT, 'MCP-011': ['AML.T0110'], 'MCP-012': ['AML.T0110'], 'MCP-013': ['AML.T0010.005', 'AML.T0109'],
  'MCP-014': ['AML.T0110'], 'MCP-015': ['AML.T0083'], 'MCP-016': ['AML.T0010.005', 'AML.T0050'],
  // Agent configuration
  'CFG-001': ['AML.T0053'], 'CFG-002': ['AML.T0053'], 'CFG-003': ['AML.T0010.005'], 'CFG-004': ['AML.T0053'],
  'CFG-005': ['AML.T0051.001', 'AML.T0093'],
  // Supply chain
  'SCH-001': ['AML.T0011.000'], 'SCH-003': ['AML.T0011.000'], 'SCH-004': ['AML.T0018'], 'SCH-005': ['AML.T0018'], 'SCH-006': ['AML.T0018'],
  // Resource consumption
  'DOS-001': ['AML.T0034', 'AML.T0029'],
};

const cweNumber = (id: string) => id.replace(/^CWE-/, '');
export const cweUrl = (id: string) => `https://cwe.mitre.org/data/definitions/${cweNumber(id)}.html`;
export const atlasUrl = (id: string) => `https://atlas.mitre.org/techniques/${id}`;
/** GitHub code scanning's tag convention: external/cwe/cwe-079. */
export const cweTag = (id: string) => `external/cwe/cwe-${cweNumber(id).padStart(3, '0')}`;
export const cweLabel = (id: string) => (CWE_NAMES[id] ? `${id} ${CWE_NAMES[id]}` : id);
export const atlasLabel = (id: string) => (ATLAS_TECHNIQUES[id] ? `${id} ${ATLAS_TECHNIQUES[id]}` : id);
