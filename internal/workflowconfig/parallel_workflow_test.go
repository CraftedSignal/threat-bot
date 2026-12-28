package workflowconfig

import (
	"fmt"
	"strings"
	"testing"
)

func jobNeeds(t *testing.T, job map[string]any) map[string]bool {
	t.Helper()
	result := map[string]bool{}
	switch x := job["needs"].(type) {
	case string:
		result[x] = true
	case []any:
		for _, v := range x {
			result[fmt.Sprint(v)] = true
		}
	default:
		t.Fatalf("job missing dependencies: %+v", job)
	}
	return result
}

func TestParallelGoChecksRemainMandatoryAndUseExactCommit(t *testing.T) {
	jobs := readWorkflow(t, "ci.yml")["jobs"].(map[string]any)
	gate := jobs["go"].(map[string]any)
	if gate["name"] != "Go checks" || gate["if"] != "always()" {
		t.Fatal("Go check aggregation must always report to existing status")
	}
	needed := jobNeeds(t, gate)
	for _, id := range []string{"race", "race_pipeline", "lint", "package_checks", "security", "container"} {
		if (id == "race" || id == "race_pipeline" || id == "lint" || id == "package_checks") && !needed[id] {
			t.Errorf("Go checks does not require %s", id)
		}
		job := jobs[id].(map[string]any)
		if job["continue-on-error"] == true || job["if"] != nil {
			t.Errorf("%s can skip or ignore a required check", id)
		}
		exact := false
		receiptUploads := 0
		for _, raw := range job["steps"].([]any) {
			step := raw.(map[string]any)
			uses, _ := step["uses"].(string)
			if strings.HasPrefix(uses, "actions/checkout@") {
				opts, _ := step["with"].(map[string]any)
				exact = opts["ref"] == "${{ github.sha }}" && opts["persist-credentials"] == false
			}
			opts, _ := step["with"].(map[string]any)
			receiptUpload := id == "race_pipeline" && step["name"] == "Retain pipeline race coverage receipt" &&
				uses == "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9" && step["if"] == "always()" &&
				opts["name"] == "pipeline-race-coverage-${{ github.run_id }}-${{ github.run_attempt }}" && opts["path"] == "${{ runner.temp }}/pipeline-race-coverage.json" && opts["if-no-files-found"] == "error"
			if receiptUpload {
				receiptUploads++
			}
			if step["continue-on-error"] == true || (step["if"] != nil && !receiptUpload) {
				t.Errorf("%s has a skippable/failure-tolerant step", id)
			}
			if id == "race_pipeline" && strings.Contains(fmt.Sprint(step["run"]), "python3 .github/scripts/race-packages.py pipeline") {
				env, _ := step["env"].(map[string]any)
				if env["CI_RACE_COVERAGE_RECEIPT"] != "${{ runner.temp }}/pipeline-race-coverage.json" {
					t.Error("pipeline execution does not bind the retained coverage receipt")
				}
			}
		}
		if !exact {
			t.Errorf("%s does not check out the exact workflow commit", id)
		}
		if id == "race_pipeline" && receiptUploads != 1 {
			t.Error("pipeline coverage receipt must be retained once even after failure")
		}
	}
	var commands strings.Builder
	for _, raw := range gate["steps"].([]any) {
		step := raw.(map[string]any)
		fmt.Fprint(&commands, step["run"])
		env, _ := step["env"].(map[string]any)
		for name, want := range map[string]string{
			"RACE_RESULT":          "${{ needs.race.result }}",
			"PIPELINE_RACE_RESULT": "${{ needs.race_pipeline.result }}",
			"LINT_RESULT":          "${{ needs.lint.result }}",
			"PACKAGE_RESULT":       "${{ needs.package_checks.result }}",
		} {
			if env[name] != want {
				t.Errorf("aggregate does not bind %s to %s", name, want)
			}
		}
	}
	for _, id := range []string{"RACE_RESULT", "PIPELINE_RACE_RESULT", "LINT_RESULT", "PACKAGE_RESULT"} {
		if !strings.Contains(commands.String(), `test "$`+id+`" = success`) {
			t.Errorf("Go aggregate does not fail closed on %s", id)
		}
	}
	for id, required := range map[string][]string{
		"race":           {"go mod download", "go mod verify", "python3 .github/scripts/race-packages.py other", "python3 .github/scripts/test-race-packages.py", "test-release-attestation-retry.py", "go test -count=1 ./internal/eval -run '^TestEvalGate$'"},
		"race_pipeline":  {"go mod download", "go mod verify", "python3 .github/scripts/race-packages.py pipeline"},
		"lint":           {"golangci-lint/v2/cmd/golangci-lint@v2.15.0", "actionlint/cmd/actionlint@v1.7.12", "make lint actionlint"},
		"package_checks": {"make format-check vet docs-check", "make release-check release-snapshot", "config validate"},
	} {
		var all strings.Builder
		for _, raw := range jobs[id].(map[string]any)["steps"].([]any) {
			fmt.Fprint(&all, raw.(map[string]any)["run"])
		}
		for _, command := range required {
			if !strings.Contains(all.String(), command) {
				t.Errorf("%s is missing required check %q", id, command)
			}
		}
	}
	checks := jobs["checks"].(map[string]any)
	if checks["name"] != "Checks" || checks["if"] != "always()" {
		t.Error("existing required status must report even after failures")
	}
	for _, id := range []string{"go", "security", "container"} {
		if !jobNeeds(t, checks)[id] {
			t.Errorf("overall required status does not depend on %s", id)
		}
	}
	step := checks["steps"].([]any)[0].(map[string]any)
	env := step["env"].(map[string]any)
	run := fmt.Sprint(step["run"])
	for name, need := range map[string]string{"GO_RESULT": "go", "SECURITY_RESULT": "security", "CONTAINER_RESULT": "container"} {
		if env[name] != "${{ needs."+need+".result }}" || !strings.Contains(run, `test "$`+name+`" = success`) {
			t.Errorf("overall status does not fail closed on %s", need)
		}
	}
}

func TestReleaseBuildCanOverlapValidationButPublishCannot(t *testing.T) {
	workflow := readWorkflow(t, "release.yml")
	perms := workflow["permissions"].(map[string]any)
	if len(perms) != 1 || perms["contents"] != "read" {
		t.Fatalf("release default permissions must remain read-only: %+v", perms)
	}
	jobs := workflow["jobs"].(map[string]any)
	version := jobs["version"].(map[string]any)
	if _, ok := version["needs"]; ok {
		t.Fatal("read-only version selection should not wait for validation")
	}
	build := jobs["build"].(map[string]any)
	needBuild := jobNeeds(t, build)
	if !needBuild["version"] || needBuild["validate"] {
		t.Fatal("unprivileged artifact build must depend on version and overlap validation")
	}
	for _, id := range []string{"version", "build"} {
		job := jobs[id].(map[string]any)
		if job["permissions"] != nil {
			t.Errorf("%s must not elevate build permissions", id)
		}
		exact := false
		for _, raw := range job["steps"].([]any) {
			step := raw.(map[string]any)
			uses, _ := step["uses"].(string)
			if strings.HasPrefix(uses, "actions/checkout@") {
				opts, _ := step["with"].(map[string]any)
				exact = opts["ref"] == "${{ github.sha }}" && opts["persist-credentials"] == false
			}
		}
		if !exact {
			t.Errorf("%s does not use exact commit without persistent credentials", id)
		}
	}
	publish := jobs["publish"].(map[string]any)
	for _, id := range []string{"validate", "version", "build"} {
		if !jobNeeds(t, publish)[id] {
			t.Errorf("publication can bypass %s", id)
		}
	}
}
