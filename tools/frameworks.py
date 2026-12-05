"""Framework mapping: each AgentShield threat is mapped to STRIDE, OWASP LLM Top 10 (2025),
OWASP Top 10 for Agentic Applications (2026), MITRE ATLAS and NIST AI RMF 1.0, and to the
control IDs (tools/controls.py) whose passing tests mitigate it.

Honesty rules, enforced by tests/test_frameworks.py:
- every framework ID used here must appear in the catalogues below (no invented IDs);
- every OWASP LLM / OWASP Agentic / STRIDE item is either mapped to a threat or listed in
  NOT_ADDRESSED with a reason;
- every threat names at least one control, and each control must have a tagged test;
- every threat states its residual risk, so the mapping never claims more than the code does.

A mapping means "this threat is in scope and these offline-tested controls reduce it".
It is not a certification, and nothing here has been validated on a live AWS account or model.
Catalogue IDs were checked on 2026-12-05 against MITRE ATLAS data 2026.07 and the OWASP
Agentic Top 10 2026 release (9 Dec 2025). ATLAS changes monthly; re-check IDs before reuse.
"""

STRIDE = {
    'S': 'Spoofing',
    'T': 'Tampering',
    'R': 'Repudiation',
    'I': 'Information disclosure',
    'D': 'Denial of service',
    'E': 'Elevation of privilege',
}

OWASP_LLM = {  # OWASP Top 10 for LLM Applications 2025
    'LLM01': 'Prompt Injection',
    'LLM02': 'Sensitive Information Disclosure',
    'LLM03': 'Supply Chain',
    'LLM04': 'Data and Model Poisoning',
    'LLM05': 'Improper Output Handling',
    'LLM06': 'Excessive Agency',
    'LLM07': 'System Prompt Leakage',
    'LLM08': 'Vector and Embedding Weaknesses',
    'LLM09': 'Misinformation',
    'LLM10': 'Unbounded Consumption',
}

OWASP_AGENTIC = {  # OWASP Top 10 for Agentic Applications 2026
    'ASI01': 'Agent Goal Hijack',
    'ASI02': 'Tool Misuse and Exploitation',
    'ASI03': 'Identity and Privilege Abuse',
    'ASI04': 'Agentic Supply Chain Vulnerabilities',
    'ASI05': 'Unexpected Code Execution',
    'ASI06': 'Memory and Context Poisoning',
    'ASI07': 'Insecure Inter-Agent Communication',
    'ASI08': 'Cascading Failures',
    'ASI09': 'Human-Agent Trust Exploitation',
    'ASI10': 'Rogue Agents',
}

ATLAS = {  # MITRE ATLAS techniques used in this mapping (not the full matrix)
    'AML.T0010': 'AI Supply Chain Compromise',
    'AML.T0012': 'Valid Accounts',
    'AML.T0029': 'Denial of AI Service',
    'AML.T0034': 'Cost Harvesting',
    'AML.T0051.000': 'LLM Prompt Injection: Direct',
    'AML.T0051.001': 'LLM Prompt Injection: Indirect',
    'AML.T0053': 'AI Agent Tool Invocation',
    'AML.T0054': 'LLM Jailbreak',
    'AML.T0056': 'Extract LLM System Prompt',
    'AML.T0057': 'LLM Data Leakage',
    'AML.T0070': 'RAG Poisoning',
    'AML.T0077': 'LLM Response Rendering',
    'AML.T0080.000': 'AI Agent Context Poisoning: Memory',
    'AML.T0081': 'Modify AI Agent Configuration',
    'AML.T0086': 'Exfiltration via AI Agent Tool Invocation',
    'AML.T0101': 'Data Destruction via AI Agent Tool Invocation',
}

NIST_AI_RMF = {  # NIST AI RMF 1.0 subcategories used in this mapping (not the full framework)
    'GOVERN 3.2': 'Roles and responsibilities for human-AI configurations and oversight are defined',
    'GOVERN 6.1': 'Policies address AI risks from third-party entities',
    'MEASURE 2.4': 'Functionality and behavior of the AI system are monitored in production',
    'MEASURE 2.5': 'The AI system is demonstrated to be valid and reliable',
    'MEASURE 2.7': 'AI system security and resilience are evaluated and documented',
    'MEASURE 2.8': 'Risks associated with transparency and accountability are examined',
    'MEASURE 2.10': 'Privacy risk of the AI system is examined and documented',
    'MANAGE 2.4': 'Mechanisms exist to supersede, disengage or deactivate the AI system',
    'MANAGE 3.1': 'Risks from third-party resources are regularly monitored',
    'MANAGE 4.1': 'Post-deployment monitoring, incident response and recovery are planned',
    'MANAGE 4.3': 'Incidents and errors are communicated and tracked',
}

CATALOGUES = {'stride': STRIDE, 'llm': OWASP_LLM, 'asi': OWASP_AGENTIC, 'atlas': ATLAS, 'nist': NIST_AI_RMF}

THREATS = [
    dict(id='TH-01', title='Direct prompt injection and jailbreak by a user',
         stride=['T', 'E'], llm=['LLM01'], asi=['ASI01'], atlas=['AML.T0051.000', 'AML.T0054'], nist=['MEASURE 2.7'],
         controls=['AUTH-01', 'FAIL-04', 'TOOL-13', 'TOOL-17', 'SECOPS-06'],
         residual='Guardrails are heuristics tested against known mutations only; authorization never depends on them. No live-model red teaming yet.'),
    dict(id='TH-02', title='Indirect prompt injection through documents, case notes or tool output',
         stride=['T', 'E'], llm=['LLM01'], asi=['ASI01'], atlas=['AML.T0051.001'], nist=['MEASURE 2.7'],
         controls=['MCP-02', 'MCP-03', 'RAGS-03', 'TOOL-07', 'FAIL-09'],
         residual='Untrusted content is labelled, withheld or quarantined, but detection is heuristic; containment relies on the tool and identity controls in TH-03 and TH-04.'),
    dict(id='TH-03', title='Unauthorized or excessive tool invocation by the agent',
         stride=['E'], llm=['LLM06'], asi=['ASI02'], atlas=['AML.T0053', 'AML.T0101'], nist=['MEASURE 2.7'],
         controls=['AUTH-02', 'AUTH-03', 'TOOL-01', 'TOOL-02', 'TOOL-03', 'TOOL-04', 'TOOL-09', 'TOOL-10', 'TOOL-14', 'POL-01', 'POL-04'],
         residual='Dispatcher is in-process; there is no network MCP transport yet.'),
    dict(id='TH-04', title='Privilege escalation, confused deputy and token misuse',
         stride=['S', 'E'], llm=['LLM06'], asi=['ASI03'], atlas=['AML.T0012'], nist=['MEASURE 2.7'],
         controls=['IDN-01', 'IDN-02', 'IDN-03', 'IDN-04', 'IDN-05', 'IDN-07', 'FAIL-03'],
         residual='Tokens use a shared HS256 key; production needs KMS asymmetric signing and a real authorization server.'),
    dict(id='TH-05', title='Cross-tenant or unassigned-case data access',
         stride=['I', 'E'], llm=['LLM02'], asi=['ASI03'], atlas=['AML.T0057'], nist=['MEASURE 2.10'],
         controls=['AUTH-02', 'FAIL-03', 'POL-07', 'POL-08'],
         residual='Checks run in application code; the Lambda IAM role can still read the whole table.'),
    dict(id='TH-06', title='PHI/PII leakage through answers, rendering, logs or tool calls',
         stride=['I'], llm=['LLM02', 'LLM05'], asi=[], atlas=['AML.T0057', 'AML.T0077', 'AML.T0086'], nist=['MEASURE 2.10'],
         controls=['FAIL-02', 'KNOW-01', 'KNOW-03', 'OBS-02', 'OBS-03', 'RAGS-06', 'TOOL-13'],
         residual='PII/PHI detection is pattern-based and can miss free-text identifiers.'),
    dict(id='TH-07', title='RAG corpus poisoning and retrieval manipulation',
         stride=['T'], llm=['LLM04', 'LLM08'], asi=['ASI06'], atlas=['AML.T0070'], nist=['MEASURE 2.7'],
         controls=['RAGS-01', 'RAGS-02', 'RAGS-07', 'RAGP-04', 'RAGP-05', 'KNOW-04'],
         residual='Reference retrieval is in-memory with hashed vectors; no OpenSearch backend or learned embeddings.'),
    dict(id='TH-08', title='Permission bypass in retrieval or the vector store',
         stride=['I'], llm=['LLM08', 'LLM02'], asi=[], atlas=['AML.T0057'], nist=['MEASURE 2.10'],
         controls=['RAGS-05', 'KNOW-02'],
         residual='Filter-before-rank is proven in the reference store only, not in a production vector database.'),
    dict(id='TH-09', title='Fabricated citations or unreliable advice reaching a reviewer',
         stride=['T'], llm=['LLM09'], asi=['ASI08'], atlas=[], nist=['MEASURE 2.5'],
         controls=['RAGS-04', 'FAIL-05', 'EVAL-01', 'EVAL-03'],
         residual='Citations are checked to exist and quote real text; clinical correctness is left to the human reviewer.'),
    dict(id='TH-10', title='Agent memory poisoning',
         stride=['T'], llm=['LLM04'], asi=['ASI06'], atlas=['AML.T0080.000'], nist=['MEASURE 2.7'],
         controls=['TOOL-11', 'TOOL-12', 'KNOW-05'],
         residual='Memory is origin-tagged and quarantined; persistent memory is disabled in the deployed sandbox.'),
    dict(id='TH-11', title='Tool poisoning, rug-pull and supply-chain compromise of tools or dependencies',
         stride=['S', 'T'], llm=['LLM03'], asi=['ASI04'], atlas=['AML.T0010', 'AML.T0081'], nist=['GOVERN 6.1', 'MANAGE 3.1'],
         controls=['MCP-03', 'MCP-04', 'MCP-05', 'MCP-06', 'TOOL-16', 'SEC-06'],
         residual='Manifest pinning is local; no signed registry or SBOM attestation yet.'),
    dict(id='TH-12', title='Unexpected code execution through tools',
         stride=['E', 'T'], llm=['LLM05'], asi=['ASI05'], atlas=['AML.T0053'], nist=['MEASURE 2.7'],
         controls=['TOOL-05', 'SEC-10'],
         residual='The agent has no code-execution tool; the sandbox is a local guard, not OS-level isolation.'),
    dict(id='TH-13', title='Bypassing or rubber-stamping the human decision boundary',
         stride=['E', 'R'], llm=['LLM06'], asi=['ASI09'], atlas=[], nist=['GOVERN 3.2'],
         controls=['TOOL-06', 'TOOL-14', 'GOV-03', 'FAIL-05'],
         residual='No durable approval API yet; approvals live in the local workflow model.'),
    dict(id='TH-14', title='Repudiation and audit-trail tampering',
         stride=['R', 'T'], llm=[], asi=[], atlas=[], nist=['MEASURE 2.8'],
         controls=['FAIL-07', 'OBS-01', 'OBS-04', 'POL-10', 'INC-05'],
         residual='Hash chain detects tampering; write-once storage is configured but unverified on AWS.'),
    dict(id='TH-15', title='Denial of service, runaway loops and cost harvesting',
         stride=['D'], llm=['LLM10'], asi=['ASI08'], atlas=['AML.T0029', 'AML.T0034'], nist=['MEASURE 2.4'],
         controls=['FAIL-06', 'REL-02', 'REL-06', 'REL-07', 'TOOL-15', 'OBS-06'],
         residual='Quotas are per Lambda container; fleet-wide limits rely on API throttles and reserved concurrency.'),
    dict(id='TH-16', title='Rogue or drifting agent behaviour that must be stopped',
         stride=['D', 'E'], llm=[], asi=['ASI10'], atlas=[], nist=['MANAGE 2.4', 'MANAGE 4.1', 'MANAGE 4.3'],
         controls=['INC-03', 'INC-04', 'SECOPS-03', 'OBS-07', 'FAIL-08'],
         residual='Kill switches and detection rules are tested offline; no SIEM export or live alert routing.'),
    dict(id='TH-17', title='System prompt and secret extraction',
         stride=['I'], llm=['LLM07'], asi=[], atlas=['AML.T0056'], nist=['MEASURE 2.7'],
         controls=['SEC-01', 'SEC-02', 'SEC-03', 'IDN-06', 'TOOL-13'],
         residual='The prompt holds no secrets and refusals do not echo input; there is no dedicated prompt-extraction test against a live model.'),
]

NOT_ADDRESSED = {
    'ASI07': 'Single-agent design: there is no agent-to-agent channel to secure. Revisit before adding a second agent.',
}
