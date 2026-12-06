# Initial threat model
Synthetic healthcare payer sandbox only. No actual patient data or coverage decisions.

Authorities: read assigned case and current tenant policy; plan limited to a single model call; act cannot issue or write an authorization; remember disabled. Trust boundaries: Cognito/JWT at API Gateway, Lambda application grant check, DynamoDB source records, Bedrock model, CloudWatch audit metadata. Model has no credentials or tools.

| Failure | Initial control | Remaining work |
|---|---|---|
| Tool misuse | No tool calls or decision writes in v0 | MCP dispatcher, tool argument validation, independent approval |
| Leakage | Field allowlist, no raw trace logging | DLP for clinical free text, protected audit, egress and vector tests |
| Escalation | Server-side case assignment, tenant match, deny by default | Separate agent identity, per-resource roles, Cedar, delegated tokens |
| Injection | Model output allowlist, no action capability | Guardrails, indirect injection tests, corpus provenance |
| Workflow corruption | Human review required | Versioned FSM and verified independent reviewer |
| Cost | Single model call, input/output cap, reserved concurrency | API throttles, per-tenant quotas, budgets and alarms |
| Audit gaps | Request ID and status only | Protected correlated audit, policy versions, alerts, retention |
| Model regression | Validate structured output | Frozen benchmark, cloud regression gate and rollback |

This is not a complete threat model or HIPAA compliance attestation. Clinical summary is free text and must contain only generated synthetic content. Case-level authorization is enforced in code; the function's database role is table-wide read, so a compromised function is a remaining trust boundary. No real EHR, OpenSearch, S3 corpus, MCP, memory, or human approval service is implemented yet.

## v0.2 update (supersedes v0 statements about absence of tools)
Plan now permits three allowlisted read tools, with case scope determined exclusively by the server. The model cannot select a target identifier, write an authorization, or obtain credentials. Grant revocation, changed tenant, inactive or changed policy, duplicate calls and unauthorized tools deny the run. Model and tool turns are bounded; timeouts fail without a decision. Evidence is still synthetic free text; tripwire coverage is limited and does not solve general injection or data leakage. Audit metadata is not a tamper-proof trace. A separate independent human approval workflow, persistent memory, MCP transport, production RAG, and independent policy service remain future work. Read checks are not atomic across the entire run.

## v0.3 update (supersedes v0.2 "future work" for items listed)
Added offline-tested controls for: tool dispatch with manifest pinning and policy/approval/idempotency; delegated agent identity; hash-chained audit; kill switches; quotas and circuit breakers; memory quarantine; filter-first retrieval; eval regression gates; incident playbooks. Still unverified on AWS and still partial: Lambda role is table-wide read; guardrails are heuristic; tokens use a shared HMAC key; no durable human-approval API; no production RAG backend; no model red teaming against a live model. See README "Honest limits" and `docs/architecture.md`.

## v0.4 update
Threats are now mapped to STRIDE, OWASP Top 10 for LLM Applications 2025, OWASP Top 10 for Agentic Applications 2026, MITRE ATLAS and NIST AI RMF 1.0 in `tools/frameworks.py`, rendered to `docs/framework-mapping.md` from passing tests only. Each threat states its residual risk. Tests fail on invented framework IDs, on any OWASP or STRIDE item that is neither mapped nor explained, and on threats that rely on controls without a tagged test. The mapping is a self-assessment and adds no AWS or live-model evidence.
