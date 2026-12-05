# RAG threat model (template filled for the PA sandbox)
| Question | Answer for AgentShield | Control | Test |
|---|---|---|---|
| What is the trusted corpus? | Sources in `Corpus.trusted_sources` (policy repo) | provenance at ingest | test_rerank_prefers_trusted_over_untrusted |
| What do we ingest but not trust? | Uploads, web, wiki | quarantine on injection score; down-weighted ranking | test_untrusted_injected_document_quarantined |
| Who can read what? | tenant + ACL groups + clearance | filter before ranking | test_acl_and_clearance_filter_before_ranking |
| How could an attacker poison retrieval? | Plant text in an ingested source | quarantine, source-level kill, version history | test_source_can_be_quarantined_wholesale |
| How could data leave via retrieval? | enumeration, canaries, image/link output | QueryGuard, canary docs, output filter | test_enumeration_guard, test_canary_document_trips_and_is_never_returned |
| How are citations checked? | cid must be retrieved and quote must occur | verify_citations | test_citations_must_exist_and_quote_real_text |
| How is stale content handled? | expiry, supersession, retention sweep, legal hold | lifecycle | test_freshness_expiry_and_supersession |
Residual risk: hashed-vector similarity is not a learned embedding; production needs a vetted embedding model and OpenSearch with the same filter-first rule.
