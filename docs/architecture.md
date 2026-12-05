# AgentShield reference architecture (v0.3)
Synthetic healthcare payer sandbox. Maps the seven layers of the system to code. "Implemented" means unit-tested offline; nothing here is verified on AWS.

```mermaid
flowchart TB
  U[Reviewer] --> L1
  subgraph L1[1 Edge identity]
    COG[Cognito access token] --> APIGW[HTTP API + throttles]
  end
  APIGW --> L2
  subgraph L2[2 Application]
    H[handler.py] --> P[pipeline.py: kill switch, quota, audit, DLQ]
  end
  P --> L3
  subgraph L3[3 Agent runtime]
    A[agent.py Session: per-call authz, budgets]
    W[workflow.py: state machine, approvals]
  end
  A --> L4
  subgraph L4[4 Tool plane]
    D[mcp.py Dispatcher: pin, scope, policy, approval, idempotency]
    PO[policy.py: default deny, forbid wins]
    ID[identity.py: delegated short-lived tokens]
  end
  A --> L5
  subgraph L5[5 Data and retrieval]
    R[rag.py: filter-first retrieval, quarantine]
    M[memory.py: origin-tagged, untrusted]
    DDB[(DynamoDB source records)]
  end
  A --> L6
  subgraph L6[6 Model]
    BR[Bedrock Converse]
    G[guardrails.py: PII, injection, output filter]
  end
  P --> L7
  subgraph L7[7 Observability and governance]
    AU[audit.py: hash-chained, write-once table]
    OB[observability.py: traces, drift]
    EV[evals.py + incident.py + readiness.py]
  end
```

| Layer | Trust boundary | Own identity | Logged | Code |
|---|---|---|---|---|
| 1 Edge identity | Cognito JWT at API Gateway | user | API logs | template.yaml |
| 2 Application | Lambda; access-token check | Lambda role | audit chain | handler.py, pipeline.py |
| 3 Agent runtime | server-scoped Session; model has no credentials | agent id (identity.py) | audit chain | agent.py, workflow.py |
| 4 Tool plane | Dispatcher is the only caller of tools | per-token `act` claim | every decision | mcp.py, policy.py, identity.py |
| 5 Data/retrieval | tenant, ACL, clearance filter before ranking | read-only data role | doc ids in trace | rag.py, memory.py |
| 6 Model | structured output only; untrusted evidence | Bedrock invoke on one ARN | prompt hash only | guardrails.py |
| 7 Observability | audit table PutItem-only | separate role | self | audit.py, observability.py |

**Blast radius rule.** A compromised layer must not reach beyond its own grant: the model has no tools of its own, the dispatcher enforces scope and approval, the audit role cannot update or delete, and `AgentContract.blast_radius()` makes the limit a number reviewers can gate on.

**Known gaps.** Lambda role still has table-wide GetItem; per-container quota (fleet limits come from API throttles + reserved concurrency); HS256 tokens with a shared key (use KMS asymmetric keys in production); no MCP transport; no OpenSearch; no Bedrock Guardrails resource; Rego/Cedar syntax not implemented (JSON policy model only).
