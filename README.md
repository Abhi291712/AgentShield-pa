# AgentShield

**A security layer for AI agents in regulated workflows.** AgentShield sits between an LLM agent and everything it can touch (patient records, tools, memory, documents) and enforces identity, authorization, guardrails, human approval, audit and incident controls **in code**, so a manipulated model cannot turn into an unauthorized action.

Agents are not chatbots. They read content an attacker can influence (documents, tool output, retrieved text) and act with real authority. One poisoned document or one over-privileged tool turns a text problem into a data leak or a wrong decision. Prompts are advice; controls have to live outside the model, be tested, and fail closed. That is what this project builds.

> **Status: v0.4, synthetic healthcare payer sandbox (prior authorization).** 182 offline tests pass. Nothing has been validated on a live AWS account yet. This is a research and portfolio project, not a certified or production-ready security product, and it must never be used with real patient data.

## What AgentShield does in practice

AgentShield is a control layer around an AI agent; it is not a new AI model. The example workflow is a reviewer asking an agent to help with a synthetic prior-authorization case:

1. The API checks the caller's identity and whether they are assigned to the case.
2. The agent receives bounded access to case information. Retrieved data is permission-filtered, and documents and tool output are treated as untrusted input.
3. Before any tool action, the dispatcher checks the agent's identity, scope, policy, arguments, and any required approval. The model cannot call tools directly.
4. The response is advice for a human reviewer, not an authorization decision. Requests needing a human decision are returned for review, and actions are recorded in the audit trail.

In short, the project demonstrates how to keep an AI agent's access narrow, require human approval for sensitive actions, and leave an auditable record. The safeguards are implemented and tested offline, but have not been validated in a live AWS environment.

## What it does

| Capability | What is enforced | Module |
|---|---|---|
| **Identity and delegation** | Agent acts as itself on behalf of a user; short-lived, audience- and case-bound tokens; scopes only ever narrow; rotation, revocation, just-in-time access | `identity.py` |
| **Authorization** | Case assignment and tenant re-checked before every tool call and the final answer; default deny | `agent.py`, `core.py` |
| **Policy as code** | Default-deny engine, forbid beats permit, versioned rollout with shadow evaluation and rollback, agent capability matrix | `policy.py` |
| **Tool plane (MCP-style)** | Pinned tool manifests, rug-pull and poisoned-description detection, connector lifecycle, JSON-RPC interception, argument validation, idempotency, sandbox | `mcp.py` |
| **Human decision boundary** | The agent can only advise; denials need two independent humans; approvals are single-use, expiring and bound to the exact arguments | `workflow.py` |
| **Guardrails** | PII/PHI detection and redaction, layered prompt-injection scoring (unicode, homoglyph, base64, obfuscation), output filtering, structured refusals | `guardrails.py` |
| **Memory and retrieval** | Origin-tagged untrusted memory, quarantine, TTL; permission filtering before ranking, citation verification, retention and legal hold | `memory.py`, `rag.py` |
| **Audit and observability** | Hash-chained, write-once audit trail (hashes and IDs only), traces, replay, drift detection, cost attribution | `audit.py`, `observability.py` |
| **Reliability** | Deadlines, safe retries, circuit breakers, per-tenant quotas, dead-letter queue, loop guard | `reliability.py` |
| **Evals and red teaming** | Versioned regression sets, release gate, judge calibration, mutation-based attack simulation | `evals.py` |
| **Incident response** | Kill switches (global, tenant, agent, tool), detection rules, containment, forensics, gated recovery, tabletops | `incident.py` |
| **Secure delivery** | Secret, vulnerability and dependency scans; change boundaries for AI-written code; release gate | `delivery.py` |
| **Framework mapping** | 17 threats mapped to STRIDE, OWASP LLM Top 10 (2025), OWASP Agentic Top 10 (2026), MITRE ATLAS and NIST AI RMF, each tied to controls with passing tests and a stated residual risk; tests reject invented IDs and unexplained gaps | `tools/frameworks.py` |
| **Readiness** | Governance checks and a production gate where missing evidence means no-go | `readiness.py` |

Every request to `POST /cases/{case_id}/agent` runs through `pipeline.py`: kill switch, authorization, quota, bounded agent run, output checks, audit, and failure handling.

## Architecture

```mermaid
flowchart LR
  U[Reviewer] --> A[API Gateway + Cognito JWT]
  A --> L[Lambda handler]
  L --> P[Pipeline: kill switch, quota, audit, DLQ]
  P --> S[Agent session: per-call authz, budgets]
  S --> D[Tool dispatcher: pin, scope, policy, approval]
  S --> B[Bedrock Converse]
  D --> DB[(DynamoDB)]
  P --> AU[(Audit table, write-once)]
```

Full layer table and trust boundaries: [`docs/architecture.md`](docs/architecture.md). Threat models: [`docs/threat-model.md`](docs/threat-model.md), [`docs/rag-threat-model.md`](docs/rag-threat-model.md). Framework mapping (STRIDE, OWASP LLM and Agentic Top 10, MITRE ATLAS, NIST AI RMF): [`docs/framework-mapping.md`](docs/framework-mapping.md).

## Quick start

```sh
python -m unittest discover -s tests -v
```

### Run the CI checks locally

CI uses Python 3.12 and runs these checks:

```sh
python -m unittest discover -s tests -v
python -m pip install cfn-lint==1.61.0
cfn-lint template.yaml
python tools/gen_coverage.py
git diff --exit-code -- docs/coverage.csv docs/validation-checklist.md docs/framework-mapping.md
```

The coverage generator updates the three documentation files from the tests and control register. If the final `git diff` reports changes, review and commit those generated updates. On Windows, the symlink security tests may need Developer Mode or symlink privileges; WSL is another way to run them in an environment like CI's Ubuntu runner.

### Deploy to an AWS sandbox
Requires AWS CLI, SAM CLI, Python 3.12, and a Bedrock model that supports Converse with tool use. Use a sandbox account with budget alerts. No credentials in the repository.

```sh
sam validate --lint
sam build
sam deploy --guided
python seed.py --table YOUR_TABLE --sub YOUR_COGNITO_SUB   # synthetic data only
```

Create a Cognito test user, obtain an **access token** (not the ID token), then:

```sh
curl -X POST -H "Authorization: Bearer $TOKEN" "$API/cases/PA-001/agent"   # assigned case: advisory + HUMAN_REVIEW_REQUIRED
curl -X POST -H "Authorization: Bearer $TOKEN" "$API/cases/PA-002/agent"   # unassigned case: 403
```

Clean up with `sam delete` and check billing.

## Testing and traceability

Each control has an ID (`tools/controls.py`) and each test is tagged with the controls it exercises. `docs/coverage.csv` marks a control as covered only when a passing test is tagged to it; `docs/validation-checklist.md` lists every control with a blank live-AWS result to fill in. Both are regenerated by CI, so they cannot drift from the tests.

## Honest limits

- Offline tests only; AWS deployment and live model evaluation are still to do. Every live-validation box is unchecked.
- Guardrails are heuristics. They resist the obfuscations in the mutation suite, not novel attacks. Authorization never depends on them.
- Retrieval is an in-memory reference implementation with hashed vectors, not learned embeddings; OpenSearch is not integrated.
- Tokens use HS256 with a shared key; production should use KMS asymmetric signing and a real authorization server.
- No MCP transport, Bedrock Guardrails resource, Cedar/Rego syntax, or SIEM export yet.
- Quotas are per Lambda container; fleet-wide limits rely on API throttles and reserved concurrency.
- The Lambda role still has table-wide read; a compromised function remains a trust boundary.
- The framework mapping is a self-assessment, not an audit or certification. MITRE ATLAS IDs were checked against data release 2026.07 and change monthly. ASI07 (inter-agent communication) is out of scope for a single-agent design.
- Governance and delivery modules provide tooling and templates, not proof that a team follows the practice.

## Roadmap

1. Deploy to an AWS sandbox and run the validation checklist, recording evidence per control.
2. Red-team against a live model; record before/after results for each fix.
3. Replace shared-key tokens with KMS signing; add Bedrock Guardrails and an OpenSearch retrieval backend.
4. Add an MCP transport behind the dispatcher and a durable approval API.

## Repository layout

```
src/        security modules and the Lambda handler
tests/      deterministic unit tests, tagged by control ID
tools/      control register and coverage generator
docs/       architecture, threat models, governance, coverage, validation checklist
template.yaml   AWS SAM template (API, Cognito, DynamoDB, audit table, alarms)
```

## License

Add a license before sharing (MIT is a common choice for portfolio projects).
