// Package nativecli builds the real command for offline end-to-end tests.
// Transport adapters are testdata-only overlays and never enter product builds.
package nativecli

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Build invokes the ordinary command build. An optional testdata-only adapter
// is compiled into a private fixture binary; it must enforce loopback transport.
func Build(t testing.TB, adapter string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("native CLI test source path unavailable")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "../../.."))
	dir := t.TempDir()
	binary := filepath.Join(dir, "threat-bot")
	args := []string{"build", "-mod=readonly", "-o", binary}
	if adapter != "" {
		raw, err := json.Marshal(map[string]any{"Replace": map[string]string{filepath.Join(root, "cmd/threat-bot/zz_manual_native_transport.go"): adapter}})
		if err != nil {
			t.Fatal(err)
		}
		overlay := filepath.Join(dir, "overlay.json")
		if err = os.WriteFile(overlay, raw, 0600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-overlay", overlay)
	}
	args = append(args, "./cmd/threat-bot")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build actual native CLI: %v\n%s", err, raw)
	}
	return binary
}
