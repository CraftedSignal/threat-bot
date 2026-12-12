package llm

import "github.com/craftedsignal/threat-bot/internal/batchrecovery"

// RequestIdentity exposes the existing durable cache/job identity to the
// audited recovery planner. It performs no inference or cache operation.
func RequestIdentity(model string, req Request) (key, schemaSHA256 string) {
	return persistentRequestKey(model, req), batchrecovery.Digest([]byte(schemaKey(req.Schema)))
}
