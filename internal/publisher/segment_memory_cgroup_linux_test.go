//go:build linux

package publisher

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

const syntheticKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const syntheticBytes = 19022857

func TestLocalGenerateSynthetic(t *testing.T) {
	path := os.Getenv("SEGMENT_GENERATE")
	if path == "" {
		t.Skip("synthetic generator only")
	}
	c := SegmentContent{Briefs: make([]BundleBrief, 4297), Digests: make([]BundleDigest, 34)}
	for i := range c.Briefs {
		b := &c.Briefs[i]
		b.ID = fmt.Sprintf("brief-%05d", i)
		b.EventID = fmt.Sprintf("event-%05d", i)
		b.Slug = fmt.Sprintf("slug-%05d", i)
		b.Title = "Synthetic title"
		b.Summary = strings.Repeat("summary ", 20)
		b.Content = strings.Repeat("synthetic content ", 200)
		b.Severity = "high"
		b.PublishedAt = "2026-11-01T00:00:00Z"
		b.Tags = []string{"synthetic", "test"}
		b.AffectedVendors = []string{"vendor"}
		b.AffectedProducts = []string{"product"}
		if i < 501 {
			b.Rules = []BundleRule{{Title: "synthetic rule", Level: "high", Detection: map[string]any{"selection": map[string]any{"EventID": 7, "value|gt": int64(9007199254740993), "path": []any{"/a", "/b"}}, "condition": "selection"}, Tests: &BundleTestSuite{Positive: []BundleTestCase{{Name: "test", Data: []map[string]any{{"value": int64(9007199254740993)}}}}}}}
		}
	}
	for i := range c.Digests {
		c.Digests[i] = BundleDigest{ID: fmt.Sprintf("digest-%d", i), Type: "daily", Title: "Synthetic", Summary: "synthetic", Content: "synthetic", Period: "2026-11-01"}
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > syntheticBytes {
		t.Fatalf("fixture exceeds target: %d", len(raw))
	}
	c.Briefs[0].Content += strings.Repeat("x", syntheticBytes-len(raw))
	raw, err = json.Marshal(c)
	if err != nil || len(raw) != syntheticBytes {
		t.Fatalf("size %d: %v", len(raw), err)
	}
	envelope, err := encryptRaw(raw, "v1", "2026-11-01T00:00:00Z", syntheticKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.StdEncoding.DecodeString(envelope.Content)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, sealed, 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("synthetic plaintext=%d sealed=%d briefs=%d detections=501 digests=%d", syntheticBytes, len(sealed), len(c.Briefs), len(c.Digests))
}

func TestLocalSyntheticCgroup(t *testing.T) {
	path := os.Getenv("SEGMENT_SYNTHETIC_FILE")
	if path == "" {
		t.Skip("container harness only")
	}
	baseline, err := strconv.Atoi(os.Getenv("SEGMENT_BASELINE_MIB"))
	if err != nil || baseline < 0 {
		t.Fatal("invalid baseline")
	}
	concurrency, err := strconv.Atoi(os.Getenv("SEGMENT_CONCURRENCY"))
	if err != nil || concurrency < 1 || concurrency > 2 {
		t.Fatal("invalid concurrency")
	}
	sealed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != syntheticBytes+28 {
		t.Fatalf("fixture sealed length %d", len(sealed))
	}
	resident, err := syscall.Mmap(-1, 0, baseline<<20, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(resident)
	for i := 0; i < len(resident); i += os.Getpagesize() {
		resident[i] = 1
	}
	runtime.GC()
	var wg sync.WaitGroup
	errs := make(chan error, concurrency)
	start := make(chan struct{})
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			copyOf := append([]byte(nil), sealed...)
			c, e := openSegment(copyOf, syntheticKey)
			if e != nil {
				errs <- e
				return
			}
			if len(c.Briefs) != 4297 || len(c.Digests) != 34 {
				errs <- fmt.Errorf("unexpected item counts")
				return
			}
			encoded, e := json.Marshal(c)
			if e != nil {
				errs <- e
				return
			}
			if len(encoded) != syntheticBytes {
				errs <- fmt.Errorf("unexpected encoded length: %d", len(encoded))
				return
			}
			_, e = encryptRaw(encoded, "v1", "2026-11-01T00:00:00Z", syntheticKey)
			if e != nil {
				errs <- e
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	runtime.KeepAlive(resident)
	for _, name := range []string{"memory.current", "memory.peak", "memory.events", "memory.max"} {
		x, e := os.ReadFile("/sys/fs/cgroup/" + name)
		if e != nil {
			t.Errorf("read %s: %v", name, e)
		} else {
			t.Logf("%s: %s", name, strings.TrimSpace(string(x)))
			switch name {
			case "memory.max":
				if strings.TrimSpace(string(x)) != "1073741824" {
					t.Errorf("memory limit is not 1 GiB")
				}
			case "memory.peak":
				peak, err := strconv.ParseUint(strings.TrimSpace(string(x)), 10, 64)
				if err != nil {
					t.Errorf("invalid memory.peak: %v", err)
				} else if peak > 928<<20 {
					t.Errorf("peak leaves less than the experimental 96 MiB reserve")
				}
			case "memory.events":
				for _, line := range strings.Split(strings.TrimSpace(string(x)), "\n") {
					fields := strings.Fields(line)
					if len(fields) == 2 && (fields[0] == "oom" || fields[0] == "oom_kill") && fields[1] != "0" {
						t.Errorf("cgroup reported %s", line)
					}
				}
			}
		}
	}
}
