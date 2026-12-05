# Governance overlay
Four artefacts, each with a named owner and a review cadence checked by `readiness.governance_gaps`:
| Artefact | File | Cadence |
|---|---|---|
| Agent Contract (capability matrix) | `policy.AgentContract`, `docs/threat-model.md` | 90 days |
| Threat model | `docs/threat-model.md`, `docs/rag-threat-model.md` | 90 days |
| Eval set | `evals.EvalSet` (frozen, versioned) | 30 days |
| Runbook | `incident.py` playbooks and tabletops | 180 days |
Human-in-the-loop is a control only while measured: `readiness.hitl_effectiveness` flags rubber-stamping. Release is gated by `readiness.evaluate_readiness`; missing evidence is a fail. Owners are not assigned in this repository; assign them before use.
