# Sending ContextHound guard events to a SIEM

The runtime guard can describe every inspection as a security event. Events
never contain message text: only SHA-256 hashes and lengths of each message,
rule IDs, CWE, MITRE ATLAS and OWASP IDs, the score and the action taken. A
user ID you pass is hashed. Masked evidence is added only with
`includeEvidence: true`.

```js
const { createGuard } = require('context-hound/runtime');
const { toEcsEvent, toOcsfFindings } = require('context-hound/telemetry');

const guard = createGuard({
  onInspect: (result, messages) => {
    // One ECS event per inspection, as a JSON line for Filebeat, Elastic
    // Agent, Vector, Fluent Bit or a Wazuh agent to pick up.
    process.stdout.write(JSON.stringify(toEcsEvent(result, messages, {
      service: 'support-bot',
      environment: 'production',
      sessionId: session.id,
      userId: user.id,
    })) + '\n');
  },
});
```

`toOcsfFindings(result, messages, context)` returns OCSF 1.3 Detection
Findings (class 2004), one per finding, for OCSF-native pipelines such as
Amazon Security Lake.

## Event fields (ECS)

| Field | Content |
|-------|---------|
| `event.kind` | `alert` when there are findings, otherwise `event` |
| `event.action` | `llm-input-inspection` or `llm-output-inspection` |
| `event.type` | `denied` when blocked, `info` with findings, `allowed` without |
| `event.risk_score`, `event.severity` | Inspection score (0 to 100) and worst finding severity |
| `rule.id`, `rule.name` | ContextHound rule and check IDs (`JBK-001`, `RTO-001`, ...) |
| `threat.framework`, `threat.technique.id` | `MITRE ATLAS` and technique IDs |
| `user.hash`, `labels.session_id`, `labels.model` | From the context you pass |
| `contexthound.blocked`, `contexthound.action` | Whether the call was blocked, and the strongest policy action |
| `contexthound.findings[]` | Rule, severity, confidence, message index and role, CWE, ATLAS, OWASP |
| `contexthound.messages[]` | Index, role, SHA-256 and length of each message |

## Detection content

- `sigma/contexthound_guard_blocked.yml`: any blocked request or response.
- `sigma/contexthound_output_exfiltration.yml`: output carrying data through
  an image URL, a secret or a canary.
- `sigma/contexthound_injection_burst.yml`: repeated injection or jailbreak
  findings from one user.
- `wazuh/contexthound_rules.xml`: the same detections as Wazuh rules for
  JSON-decoded events.

Convert the Sigma rules to your SIEM's query language with
[pySigma](https://github.com/SigmaHQ/pySigma) or `sigma-cli`, and tune
thresholds to your traffic.
