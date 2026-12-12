# Audited recovery of expired paid batch outputs

Approved scope: recover at most three exact extraction requests whose original terminal Vertex outputs are irrecoverably absent. This is an operator procedure, never an automatic retry policy. Original references, quarantines, evidence, approval, and submission identity remain durable.

A bounded, hashed plan binds the retained source revision and payload, current extraction schema/prompt/model request key, expected review reference, provider terminal state/output directory, and evidence digest. Planning opens SQLite read-only and performs no inference. Execution requires the exact plan SHA-256, operator identity and approval reference, unexpired evidence, current configuration equality, and fresh authenticated provider/output-absence checks.

Immediately before any paid POST, one SQLite transaction rechecks the exact retained input, expected hold, and absence of accepted cache/checkpoint/draft/index/publication/outbox outcomes. It archives the plan/approval and reserves a unique replacement intent per original request. Re-execution returns that existing attempt; it never creates another. A crash or uncertain POST retains the creation intent for the existing normal provider lookup. A provably rejected/unsent submission becomes an explicit review tombstone, not an empty ledger slot.

Submission reuses the normal Vertex batch creation protocol. It does not collect, fabricate, or cache answers. The running service recovers the new job through its existing typed validation, accepted result cache, processing checkpoint, grounding, and publication gates. Recovery changes neither retry budgets nor quarantine evidence.

No live execution is authorized by this design alone. The operator must review the concrete three-item plan and bind its hash to an explicit approval before applying it.
