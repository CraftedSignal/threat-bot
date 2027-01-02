package main

import (
	"testing"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/llm"
)

// Failure cases: a configured writer is ignored, so that the main model does its
// work; one takes the place of the other; naming the main model again starts a
// second client for it.
func TestWritersHaveTheirOwnClients(t *testing.T) {
	for role, tc := range map[string]struct {
		configure func(*config.LLMConfig, string)
		client    func(llmClientSet) (llm.Client, string)
		other     func(llmClientSet) llm.Client
	}{
		"report": {
			func(c *config.LLMConfig, m string) { c.ReportModel = m },
			func(s llmClientSet) (llm.Client, string) { return s.Report, s.ReportModel },
			func(s llmClientSet) llm.Client { return s.Rules },
		},
		"rules": {
			func(c *config.LLMConfig, m string) { c.RulesModel = m },
			func(s llmClientSet) (llm.Client, string) { return s.Rules, s.RulesModel },
			func(s llmClientSet) llm.Client { return s.Report },
		},
	} {
		for model, own := range map[string]bool{"": false, "small": false, "large": true} {
			cfg := config.LLMConfig{Provider: "ollama", Model: "small"}
			tc.configure(&cfg, model)
			clients, err := buildLLMClients(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			client, name := tc.client(clients)
			if (client != nil) != own || own && name != model || tc.other(clients) != nil {
				t.Errorf("%s_model %q: own client = %t (%q), want %t; other writer = %v", role, model, client != nil, name, own, tc.other(clients))
			}
		}
	}
}
