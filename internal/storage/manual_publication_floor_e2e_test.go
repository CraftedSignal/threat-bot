// Promoted from the pre-implementation native floor matrix; no external binary or private evidence directory is required.
package storage

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/testutil/nativecli"
)

func floorNativeHash(path string) string {
	raw, e := os.ReadFile(path)
	if e != nil {
		return "ERROR"
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func floorNativeTyped(t *testing.T, d *DB) string {
	t.Helper()
	rows, e := d.db.Query(`SELECT name,coalesce(sql,'') FROM sqlite_schema WHERE type='table' ORDER BY name`)
	if e != nil {
		t.Fatal(e)
	}
	type table struct{ name, ddl string }
	tables := []table{}
	for rows.Next() {
		var v table
		if e = rows.Scan(&v.name, &v.ddl); e != nil {
			t.Fatal(e)
		}
		tables = append(tables, v)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	_ = rows.Close()
	if len(tables) != 40 {
		t.Fatalf("actual native table count=%d, expected40 unchanged", len(tables))
	}
	var schema string
	if e = d.db.QueryRow(`SELECT json_group_array(json_array(type,name,tbl_name,rootpage,sql)) FROM (SELECT * FROM sqlite_schema ORDER BY type,name,tbl_name)`).Scan(&schema); e != nil {
		t.Fatal(e)
	}
	var ver int
	if e = d.db.QueryRow(`PRAGMA user_version`).Scan(&ver); e != nil {
		t.Fatal(e)
	}
	h := sha256.New()
	fmt.Fprintln(h, schema, ver)
	for _, table := range tables {
		quoted := `"` + strings.ReplaceAll(table.name, `"`, `""`) + `"`
		noRowid := strings.Contains(strings.ToUpper(table.ddl), "WITHOUT ROWID")
		columns, e := d.db.Query("PRAGMA table_info(" + quoted + ")")
		if e != nil {
			t.Fatal(e)
		}
		items := []string{}
		if !noRowid {
			items = append(items, "rowid")
		}
		type key struct {
			order int
			name  string
		}
		keys := []key{}
		for columns.Next() {
			var cid, notnull, pk int
			var column, typ string
			var def any
			if e = columns.Scan(&cid, &column, &typ, &notnull, &def, &pk); e != nil {
				t.Fatal(e)
			}
			q := `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
			items = append(items, "typeof("+q+")", "CASE WHEN typeof("+q+")='blob' THEN hex("+q+") ELSE "+q+" END")
			if pk > 0 {
				keys = append(keys, key{pk, q})
			}
		}
		if e = columns.Err(); e != nil {
			t.Fatal(e)
		}
		_ = columns.Close()
		projection, order := "rowid,*", "rowid"
		if noRowid {
			if len(keys) == 0 {
				t.Fatalf("WITHOUT ROWID table %s has no native primary key", table.name)
			}
			sort.Slice(keys, func(i, j int) bool { return keys[i].order < keys[j].order })
			names := []string{}
			for _, k := range keys {
				names = append(names, k.name)
			}
			projection, order = "*", strings.Join(names, ",")
		}
		var raw string
		if e = d.db.QueryRow("SELECT json_group_array(json_array(" + strings.Join(items, ",") + ")) FROM (SELECT " + projection + " FROM " + quoted + " ORDER BY " + order + ")").Scan(&raw); e != nil {
			t.Fatalf("typed %s: %v", table.name, e)
		}
		fmt.Fprintln(h, table.name, noRowid, raw)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}
func TestManualFloorActualNativeCLI(t *testing.T) {
	binary := nativecli.Build(t, "")
	outDir := t.TempDir()
	bindingFor := func(db string) []byte {
		raw, _ := json.Marshal(map[string]string{"contract": "manual-editorial-floor-instance-v1", "expected_image": "example.invalid/native@sha256:" + strings.Repeat("a", 64), "pvc_name": "native-fixture", "pvc_uid": "22222222-2222-4222-8222-222222222222", "database_path": db})
		return raw
	}
	run := func(t *testing.T, path string, binding []byte, output string) ([]byte, int) {
		t.Helper()
		cmd := exec.Command(binary, "publication-reader-floor", "--db", path, "--binding-json", "/dev/stdin", "--pod-uid-env", "POD_UID", "--output", output)
		cmd.Stdin = bytes.NewReader(binding)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "POD_UID=11111111-1111-4111-8111-111111111111"}
		raw, e := cmd.CombinedOutput()
		code := 0
		if e != nil {
			if status, ok := e.(*exec.ExitError); ok {
				code = status.ExitCode()
			} else {
				t.Fatal(e)
			}
		}
		return raw, code
	}
	for _, phase := range []string{"clean_WAL_no_sidecars", "committed_WAL_present", "absent_lock_unknown", "malformed_mode3", "orphan_typed", "orphan_typed_blob", "orphan_blob_id", "orphan_blob_kind", "orphan_blob_seq", "generic0_text", "generic0_blob", "generic1_text", "generic1_blob", "unsupported_mode2", "active_sender", "caller_zero_forbidden", "output_alias_DB"} {
		t.Run(phase, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "native.db")
			d, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = d.Close() }()
			if e = d.CreateDraft(&Draft{ID: "selected", Status: StatusApproved, SourceIDs: `["s1"]`, BriefYAML: "private fixture candidate", CreatedAt: time.Now().UTC()}); e != nil {
				t.Fatal(e)
			}
			var unlock func()
			if phase != "absent_lock_unknown" {
				unlock, e = d.LockPublication()
				if e != nil {
					t.Fatal(e)
				}
				if phase != "active_sender" {
					unlock()
					unlock = nil
				}
			}
			if unlock != nil {
				defer unlock()
			}
			switch phase {
			case "malformed_mode3":
				_, e = d.db.Exec(`INSERT INTO publication_intents VALUES('selected','PRIVATE-NATIVE-DESCRIPTOR','',3,'2026-02-01T00:00:00Z')`)
			case "orphan_typed", "orphan_typed_blob", "orphan_blob_id", "orphan_blob_kind", "orphan_blob_seq":
				_, e = d.db.Exec(`INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES('orphan','brief',?,1,'2026-02-01T00:00:00Z')`, DraftPublicationOutboxPrefix+base64.StdEncoding.EncodeToString([]byte(`{"drafts":{"contract":"manual-editorial-publication-v1"}}`))+"\nPRIVATE-NATIVE-CANDIDATE")
			case "unsupported_mode2":
				_, e = d.db.Exec(`INSERT INTO publication_intents VALUES('selected','PRIVATE-RESERVED','',2,'2026-02-01T00:00:00Z')`)
			}
			if e != nil {
				t.Fatal(e)
			}
			if strings.HasPrefix(phase, "orphan_") {
				col := ""
				switch phase {
				case "orphan_typed_blob":
					col = "brief_yaml"
				case "orphan_blob_id":
					col = "brief_id"
				case "orphan_blob_kind":
					col = "kind"
				case "orphan_blob_seq":
					col = "seq"
				}
				if col != "" {
					if _, e = d.db.Exec("UPDATE publish_outbox SET " + col + "=CAST(" + col + " AS BLOB)"); e != nil {
						t.Fatal(e)
					}
				}
			}
			if strings.HasPrefix(phase, "generic") {
				complete := "false"
				if strings.HasPrefix(phase, "generic1") {
					complete = "true"
				}
				wire := DraftPublicationOutboxPrefix + base64.StdEncoding.EncodeToString([]byte(`{"purpose":"brief","drafts":[{"id":"selected","complete":`+complete+`}],"committed":false}`)) + "\nPRIVATE-NATIVE-CANDIDATE"
				var payload any = wire
				if strings.HasSuffix(phase, "_blob") {
					payload = []byte(wire)
				}
				if _, e = d.db.Exec(`INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES('generic','brief',?,1,'2026-02-01T00:00:00Z')`, payload); e != nil {
					t.Fatal(e)
				}
			}
			beforeTyped := floorNativeTyped(t, d)
			if phase != "committed_WAL_present" {
				if e = d.Close(); e != nil {
					t.Fatal(e)
				}
				if _, e = os.Stat(path + "-wal"); !os.IsNotExist(e) {
					t.Fatal("clean-close WAL unexpectedly remains")
				}
			}
			before := floorNativeHash(path)
			binding := bindingFor(path)
			if phase == "caller_zero_forbidden" {
				binding = bytes.Replace(binding, []byte(`"contract":`), []byte(`"zero_manual_state":true,"contract":`), 1)
			}
			output := filepath.Join(filepath.Dir(path), "summary.json")
			if phase == "output_alias_DB" {
				output = path
			}
			raw, code := run(t, path, binding, output)
			want := 0
			switch phase {
			case "malformed_mode3", "orphan_typed", "orphan_typed_blob", "orphan_blob_id", "orphan_blob_kind", "orphan_blob_seq", "unsupported_mode2", "active_sender", "caller_zero_forbidden", "output_alias_DB":
				want = 2
			}
			if code != want {
				t.Fatalf("native code=%d want=%d output=%s", code, want, raw)
			}
			if bytes.Contains(raw, []byte("PRIVATE-")) {
				t.Fatal("private body in native output")
			}
			if before != floorNativeHash(path) {
				t.Fatal("native CLI changed source database bytes")
			}
			ro, e := OpenReadOnly(path)
			if e != nil {
				t.Fatal(e)
			}
			afterTyped := floorNativeTyped(t, ro)
			_ = ro.Close()
			if beforeTyped != afterTyped {
				t.Fatal("source40 typed contents/rowids/full schema/user_version changed")
			}
			var summary map[string]any
			if phase != "output_alias_DB" {
				b, e := os.ReadFile(output)
				if e != nil {
					t.Fatal(e)
				}
				if len(b) > 3072 || json.Unmarshal(b, &summary) != nil {
					t.Fatal("termination metadata invalid/oversized")
				}
				if summary["unsupported_writable_allowed"] != false || summary["instance_binding_verified_by_native_process"] != false {
					t.Fatal("native output manufactured writable/instance authority")
				}
				if want == 0 && summary["status"] != "observed" {
					t.Fatal("missing observed receipt")
				}
				if want != 0 && summary["status"] != "refused" {
					t.Fatal("missing refusal receipt")
				}
				if phase == "absent_lock_unknown" && summary["sender_exclusion"] != "lock_absent_unknown" {
					t.Fatal("lock absence mislabeled clean")
				}
			}
			if strings.HasPrefix(phase, "orphan_") && (summary["typed_object_rows"] != float64(1) || summary["orphan_typed_rows"] != float64(1) || summary["zero_manual_state"] != false) {
				t.Fatalf("typed orphan escaped inspection: %v", summary)
			}
			if strings.HasPrefix(phase, "generic") && (summary["typed_object_rows"] != float64(0) || summary["zero_manual_state"] != true) {
				t.Fatalf("generic0/1 became manual authority: %v", summary)
			}
			t.Logf("native floor case=%s exit=%d before=%s after=%s", phase, code, beforeTyped, afterTyped)
			record, _ := json.MarshalIndent(map[string]any{"case": phase, "binary_sha256": floorNativeHash(binary), "exit_code": code, "expected_exit": want, "all40_typed_rows_rowids_fullschema_userversion_before": beforeTyped, "after": afterTyped, "database_bytes_sha256_before": before, "after_database_bytes_sha256": floorNativeHash(path), "summary": summary, "source_mutation": false, "fixture_only": true}, "", "  ")
			if e = os.WriteFile(filepath.Join(outDir, phase+".json"), append(record, '\n'), 0600); e != nil {
				t.Fatal(e)
			}
		})
	}
	t.Run("offline_capability_exact_no_DB_config_env", func(t *testing.T) {
		cmd := exec.Command(binary, "publication-reader-floor", "--capabilities")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		raw, e := cmd.CombinedOutput()
		want := []byte("{\"schema_version\":1,\"reader_protocols\":[\"manual-editorial-publication-v1\"]}\n")
		if e != nil || !bytes.Equal(raw, want) || len(raw) > 1024 {
			t.Fatalf("offline ABI %q %v", raw, e)
		}
		_ = os.WriteFile(filepath.Join(outDir, "capabilities.stdout"), raw, 0600)
	})
	t.Run("mode_RO_survives_queryonly_disabled", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "native.db")
		d, e := Open(path)
		if e != nil {
			t.Fatal(e)
		}
		_ = d.Close()
		before := floorNativeHash(path)
		ro, e := OpenReadOnly(path)
		if e != nil {
			t.Fatal(e)
		}
		defer ro.Close()
		for _, q := range []string{`INSERT INTO digest_state(digest_type,last_published,period) VALUES('no','2026-02-01T00:00:00Z','no')`, `CREATE TABLE forbidden(x)`, `PRAGMA user_version=9`} {
			if _, e = ro.db.Exec(q); e == nil || !strings.Contains(strings.ToLower(e.Error()), "readonly") {
				t.Fatalf("readonly SQL refusal not established for %s: %v", q, e)
			}
		}
		if _, e = ro.db.Exec(`PRAGMA query_only=OFF`); e != nil {
			t.Fatal(e)
		}
		if _, e = ro.db.Exec(`CREATE TABLE forbidden(x)`); e == nil {
			t.Fatal("mode=ro bypassed")
		}
		if before != floorNativeHash(path) {
			t.Fatal("mode=ro changed DB")
		}
	})
	t.Run("missing_database_never_initialized", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.db")
		_, code := run(t, path, bindingFor(path), filepath.Join(filepath.Dir(path), "refused.json"))
		if code != 2 {
			t.Fatal("missing DB accepted")
		}
		if _, e := os.Stat(path); !os.IsNotExist(e) {
			t.Fatal("missing source auto-created")
		}
	})
}
