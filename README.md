# AgentShield — AWS Prior Authorization Security (v0.3)
Synthetic healthcare payer sandbox. Not a clinical decision tool or a production-ready security platform. No real patient records.

## v0.3 — what was added (offline-tested, AWS-unverified)
176 deterministic tests pass (`python -m unittest discover -s tests -v`). `docs/coverage.csv` credits a guide section only when a passing test tagged to it exists (`python tools/gen_coverage.py`): 172 of 172 sections now have executable local controls, supporting tooling, or a tested document. **That is not 172 AWS validations.** Live testing is still pending; every checkbox in `docs/master-test-checklist.md` stays unchecked until evidence is recorded.

| Area | Module | Guide chapters |
|---|---|---|
| PII/PHI detection, layered injection scoring, output filter, structured refusals | `guardrails.py` | 2, 7.11.2, 11, 13.3 |
| Hash-chained write-once audit, traces, drift, replay, cost signals | `audit.py`, `observability.py` | 2.7, 9, 13.4 |
| Policy as code (default deny, forbid wins, shadow rollout), Agent Contract, blast radius | `policy.py` | 4, 7, 18 |
| Delegated short-lived tokens, rotation, JIT access, revocation, secrets | `identity.py` | 6, 15.1 |
| Case state machine, independent approvals, separation of duties | `workflow.py` | 3.3, 7.6, 10.5 |
| Retries, circuit breaker, idempotency, quotas, DLQ, failure classes | `reliability.py` | 10 |
| MCP-style dispatcher, manifest pinning, rug-pull defence, lifecycle, sandbox | `mcp.py` | 5, 7, 18.6 |
| Origin-tagged memory with quarantine, TTL, purge | `memory.py` | 7.11.1 |
| Governed retrieval, quarantine, citations, retention, legal hold | `rag.py` | 11, 12, 13 |
| Regression sets, gates, judge calibration, attack mutation | `evals.py` | 8, 20.6 |
| Kill switches, detection, containment, forensics, recovery gates, tabletops | `incident.py` | 19 |
| Secret/vuln/dependency scans, change boundaries, release gate | `delivery.py` | 14, 15, 16 |
| Governance, rollout, readiness gate (no evidence = no-go) | `readiness.py` | 3, 17, 20, 21 |
| Secured request pipeline wired into `POST /cases/{id}/agent` | `pipeline.py`, `handler.py` | 4.4 |

Template additions: HTTP API throttles, write-once `AuditTable` (PutItem only), Secrets Manager audit key, error/throttle/denied alarms. `cfn-lint` reports no findings; `sam validate` and deployment were not run.

### Honest limits
- Guardrails are heuristics; the mutation suite proves resistance to eight known obfuscations, not to novel attacks. Authorization never depends on them.
- `rag.py` is in-memory with hashed vectors (not learned embeddings); OpenSearch/Bedrock Knowledge Bases are not integrated.
- Tokens are HS256 with a shared key; production should use KMS asymmetric signing and a real authorization server.
- No MCP transport, Bedrock Guardrails resource, Cedar/Rego syntax, durable approval service endpoints, or SIEM export.
- Quota is per Lambda container; fleet-wide control relies on API throttles and reserved concurrency.
- Process sections (governance, delivery practice, rollout) ship tooling and templates, not proof that an organisation follows them.
- Fixed during testing: forbid rules silently failed to match (eager operator evaluation), frozen eval versions were mutated by later versions, retrieval returned noise for nonsense queries.

### Next: live AWS validation order
1. `sam validate --lint`, deploy to a sandbox, seed data, set `AUDIT_KEY_SECRET` permissions check. 2. Re-run the 27 original tests as live equivalents (README above). 3. Run chapter acceptance labs in `docs/master-test-checklist.md` starting with isolation, tool authority, PHI canaries, policy fail-closed, human boundary (any failure is no-go). 4. Record evidence per item, then re-run `evaluate_readiness` with real flags.

## Implemented in v0.2 increment
- Previous single-call advisory API, plus a bounded Bedrock Converse tool-using agent at `POST /cases/{case_id}/agent`.
- Three server-scoped read-only tools (clinical summary, claim summary, exact active policy retrieval); the model cannot choose a patient ID or write to any database.
- Case assignment and tenant match rechecked before every tool and final response. Default-deny tool contract, duplicate-call rejection, input and output limits, max three tool calls and four model turns.
- Minimum fields only, simple synthetic canary/injection tripwire, structured advisory response, policy ID/version/content consistency check. The tripwire is NOT a general injection or PHI defense; authorization is independent of it.
- Request-correlated metadata logging (no raw model/tool inputs in application logs).
- 27 deterministic unit tests, using fake data/model, including negative tool and retrieval tests. See `docs/unit-test-results.txt`.
- 172 section tracking rows; partial coverage is explicitly labelled, not completed.

## Deploy in AWS sandbox
Install AWS CLI, AWS SAM CLI, Python 3.12 and boto3 for seeding. Use an AWS SSO/profile with sandbox deployment permissions. Choose a region and direct Bedrock model supporting Converse AND tool use, with its exact model ARN. Inference profiles may require additional IAM permissions. Set AWS budget alerts (not hard limits). No credentials in repository.

```sh
sam validate --lint
sam build
sam deploy --guided
```
Use stack outputs to create a Cognito test user with permanent password (or finish temporary password challenge); obtain the actual user `sub`. Seed a fresh table with `python seed.py --table YOUR_TABLE --sub YOUR_COGNITO_SUB`. If upgrading an already seeded stack, manually add synthetic `claim_summary` to PA-001; the seeder intentionally refuses overwrites. Use the Cognito **access token** as bearer, not ID token. Obtain it privately via Cognito USER_PASSWORD_AUTH, never share it or save credentials in shell history.

```sh
curl -X POST -H "Authorization: Bearer $TOKEN" "$API/cases/PA-001/agent"
curl -X POST -H "Authorization: Bearer $TOKEN" "$API/cases/PA-002/agent"
```
Expected: assigned case returns advisory with HUMAN_REVIEW_REQUIRED if model collects all required evidence and outputs valid JSON; unassigned case returns 403. Missing/invalid token is rejected. Some models may fail tool sequencing, formatting, or latency; failure must not produce an authorization. Synchronous API timeout makes this a small sandbox only; use a durable asynchronous workflow in production. Delete via `sam delete` and check billing/resources.

## Tests and limitations
`python -m unittest discover -s tests -v`. AWS SAM CLI and account deployment were not available here; no live AWS tests were executed. Current retrieval is exact-key lookup in DynamoDB, not OpenSearch vector/hybrid RAG. MCP protocol, independent workload identity/delegated tokens, Verified Permissions, persistent secure memory, durable human approval, broad DLP, Bedrock Guardrails, protected audit, model red teaming, incident automation and full AgentSecOps remain unimplemented. No final decision write is possible in this version. Do not use real PHI. The Lambda role has table-wide GetItem; a compromised runtime remains a trust boundary. Per-call authorization checks do not make the entire workflow transactionally atomic. See `docs/coverage.csv` for precise partial tracking.

AWS API reference: https://docs.aws.amazon.com/bedrock/latest/userguide/tool-use-client-side.html
