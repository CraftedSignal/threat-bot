package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

func runSourcesReview(args []string) {
	if err := sourceReviewCommand(args, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "source review:", err)
		os.Exit(1)
	}
}

func sourceReviewCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sources review list|show|resolve [flags] [REVIEW_ID]")
	}
	action := args[0]
	fs := flag.NewFlagSet("sources review "+action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var after, dir, expect, operator, reason, receiptDir string
	limit := 25
	apply := false
	switch action {
	case "list":
		fs.IntVar(&limit, "limit", 25, "Maximum open reviews (1-100)")
		fs.StringVar(&after, "after", "", "Keyset cursor from previous page")
	case "show":
		fs.StringVar(&dir, "out", "", "Create a new private export directory")
	case "resolve":
		fs.BoolVar(&apply, "apply", false, "Apply explicit source-only human disposition")
		fs.StringVar(&expect, "expect-sha256", "", "Expected retained payload SHA256")
		fs.StringVar(&operator, "operator", "", "Human decision owner")
		fs.StringVar(&reason, "reason", "", "Human decision rationale")
		fs.StringVar(&receiptDir, "receipt-dir", "", "New private original/decision receipt directory")
	default:
		return fmt.Errorf("unknown review command")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	id := ""
	if action == "list" {
		if fs.NArg() != 0 || limit < 1 || limit > 100 {
			return fmt.Errorf("list requires limit 1-100 and no review ID")
		}
	} else {
		if fs.NArg() != 1 {
			return fmt.Errorf("show/resolve require one exact review ID")
		}
		id = fs.Arg(0)
		if !reviewHex(id) {
			return fmt.Errorf("review ID must be 64 lowercase hexadecimal characters")
		}
	}
	if after != "" && !reviewHex(after) {
		return fmt.Errorf("invalid review cursor")
	}
	if apply && (!reviewHex(expect) || strings.TrimSpace(operator) == "" || len(operator) > 128 || strings.TrimSpace(reason) == "" || len(reason) > 1024 || receiptDir == "") {
		return fmt.Errorf("apply requires expected SHA256, operator, reason and a new private receipt directory")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	d, err := storage.OpenReadOnly(cfg.DB.Path)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if action == "list" {
		rows, err := d.SourceReviews(after, limit+1)
		if err != nil {
			return err
		}
		next := ""
		if len(rows) > limit {
			rows = rows[:limit]
			next = rows[len(rows)-1].ID
		}
		return json.NewEncoder(out).Encode(struct {
			Reviews []storage.SourceReview `json:"reviews"`
			Next    string                 `json:"next_after"`
		}{rows, next})
	}
	r, err := d.SourceReview(id)
	if err != nil {
		return err
	}
	if r == nil {
		return fmt.Errorf("source review not found")
	}
	if action == "show" {
		if dir != "" {
			if _, err := writePrivateReviewFiles(dir, map[string][]byte{"review.json": []byte(r.Payload)}); err != nil {
				return err
			}
		}
		return json.NewEncoder(out).Encode(r)
	}
	if !apply {
		return json.NewEncoder(out).Encode(struct {
			Review   *storage.SourceReview `json:"review"`
			Preview  bool                  `json:"preview"`
			Decision string                `json:"decision"`
		}{r, true, "source_not_actionable"})
	}
	if r.PayloadSHA256 != expect || r.Disposition != storage.SourceReviewOpen {
		return fmt.Errorf("source review changed or is already closed")
	}
	v := storage.SourceReviewDecision{ReviewID: r.ID, Decision: "source_not_actionable", Operator: operator, Reason: reason, OriginalSHA256: expect}
	decision, err := json.Marshal(v)
	if err != nil {
		return err
	}
	original, err := json.Marshal(struct {
		Review  *storage.SourceReview `json:"review"`
		Payload json.RawMessage       `json:"payload"`
	}{r, json.RawMessage(r.Payload)})
	if err != nil {
		return err
	}
	paths, err := writePrivateReviewFiles(receiptDir, map[string][]byte{"original-review.json": original, "decision.json": decision})
	if err != nil {
		return err
	}
	v.ReceiptPath = paths["decision.json"]
	v.ReceiptSHA256 = fmt.Sprintf("%x", sha256.Sum256(decision))
	// Actual file and directory durability precedes even opening the write path.
	if err := d.Close(); err != nil {
		return err
	}
	writer, err := storage.Open(cfg.DB.Path)
	if err != nil {
		return err
	}
	defer func() { _ = writer.Close() }()
	if err := writer.ResolveSourceReview(v); err != nil {
		return err
	}
	r.Disposition = storage.SourceReviewClosed
	return json.NewEncoder(out).Encode(struct {
		ReviewID    string `json:"review_id"`
		Disposition string `json:"disposition"`
		Receipt     string `json:"receipt_sha256"`
	}{r.ID, r.Disposition, v.ReceiptSHA256})
}

func reviewHex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func writePrivateReviewFiles(dir string, files map[string][]byte) (map[string]string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(abs, 0700); err != nil {
		return nil, fmt.Errorf("creating new private review directory: %w", err)
	}
	paths := map[string]string{}
	for name, data := range files {
		path := filepath.Join(abs, name)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		_, writeErr := f.Write(data)
		if writeErr == nil {
			writeErr = f.Sync()
		}
		closeErr := f.Close()
		if writeErr != nil {
			return nil, writeErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		paths[name] = path
	}
	// Sync directory entries and the new directory's parent before any DB write.
	for _, path := range []string{abs, filepath.Dir(abs)} {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		syncErr := f.Sync()
		closeErr := f.Close()
		if syncErr != nil {
			return nil, syncErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}
	return paths, nil
}
