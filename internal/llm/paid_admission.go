package llm

import (
	"context"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
)

// WithPaidAdmission belongs inside durable caching and outside health tracking.
// Cache hits need no new admission; every provider call and its retries do.
func WithPaidAdmission(client Client, gate *paidadmission.Gate) Client {
	if gate == nil {
		return client
	}
	return &admissionClient{inner: client, gate: gate}
}

type admissionClient struct {
	inner Client
	gate  *paidadmission.Gate
}
type paidAdmissionContextKey struct{}

func withPaidAdmission(ctx context.Context, gate *paidadmission.Gate) context.Context {
	if gate == nil {
		return ctx
	}
	return context.WithValue(ctx, paidAdmissionContextKey{}, gate)
}
func checkPaidAdmission(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if gate, ok := ctx.Value(paidAdmissionContextKey{}).(*paidadmission.Gate); ok {
		return gate.Check()
	}
	return nil
}
func checkGate(gate *paidadmission.Gate) error {
	if gate != nil {
		return gate.Check()
	}
	return nil
}
func (c *admissionClient) Generate(ctx context.Context, prompt, system string) (string, error) {
	ctx = withPaidAdmission(ctx, c.gate)
	if err := checkPaidAdmission(ctx); err != nil {
		return "", err
	}
	return c.inner.Generate(ctx, prompt, system)
}
func (c *admissionClient) GenerateJSON(ctx context.Context, prompt, system string, out any) error {
	ctx = withPaidAdmission(ctx, c.gate)
	if err := checkPaidAdmission(ctx); err != nil {
		return err
	}
	return c.inner.GenerateJSON(ctx, prompt, system, out)
}
func (c *admissionClient) GenerateStructured(ctx context.Context, prompt, system string, schema *Schema, out any) error {
	ctx = withPaidAdmission(ctx, c.gate)
	if err := checkPaidAdmission(ctx); err != nil {
		return err
	}
	return c.inner.GenerateStructured(ctx, prompt, system, schema, out)
}

// WithPaidAdmission configures new-submission admission without blocking GETs
// and downloads for work already dispatched.
func (b *VertexBatch) WithPaidAdmission(gate *paidadmission.Gate) *VertexBatch {
	b.admission = gate
	return b
}
func (c *PrefetchClient) WithPaidAdmission(gate *paidadmission.Gate) *PrefetchClient {
	c.admission = gate
	if runner, ok := c.runner.(*VertexBatch); ok {
		runner.WithPaidAdmission(gate)
	}
	return c
}

// Recoverer harvests existing paid work without creating work or falling live.
type Recoverer interface {
	Recover(context.Context, []Request)
}

var _ Recoverer = (*PrefetchClient)(nil)

func (c *PrefetchClient) Recover(ctx context.Context, reqs []Request) { c.prefetch(ctx, reqs, true) }
