package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

const publicationReaderFloorContract = "manual-editorial-reader-floor-v1"
const publicationFloorBindingContract = "manual-editorial-floor-instance-v1"
const publicationFloorBindingBytes = 16384
const publicationFloorSummaryBytes = 3072

type publicationFloorBinding struct {
	Contract      string `json:"contract"`
	ExpectedImage string `json:"expected_image"`
	PVCName       string `json:"pvc_name"`
	PVCUID        string `json:"pvc_uid"`
	DatabasePath  string `json:"database_path"`
}
type publicationFloorFile struct {
	Path   string    `json:"path"`
	Device uint64    `json:"device"`
	Inode  uint64    `json:"inode"`
	Size   int64     `json:"size"`
	Mtime  time.Time `json:"mtime_utc"`
}
type publicationFloorSummary struct {
	Contract                   string                `json:"contract"`
	Status                     string                `json:"status"`
	Reason                     string                `json:"reason"`
	ObservedAt                 time.Time             `json:"observed_at"`
	ReaderCapability           string                `json:"reader_capability"`
	BinaryVersion              string                `json:"binary_version"`
	BinaryRevision             string                `json:"binary_revision"`
	PodUID                     string                `json:"pod_uid,omitempty"`
	ExpectedImage              string                `json:"expected_image,omitempty"`
	PVCName                    string                `json:"pvc_name,omitempty"`
	PVCUID                     string                `json:"pvc_uid,omitempty"`
	BindingSHA256              string                `json:"binding_json_sha256,omitempty"`
	Database                   *publicationFloorFile `json:"database,omitempty"`
	ManualIntents              int                   `json:"manual_intents"`
	OtherModes                 int                   `json:"unsupported_intent_modes"`
	TypedRows                  int                   `json:"typed_object_rows"`
	MalformedIntents           int                   `json:"malformed_manual_intents"`
	OrphanRows                 int                   `json:"orphan_typed_rows"`
	ZeroManualState            bool                  `json:"zero_manual_state"`
	StateSHA256                string                `json:"manual_state_sha256,omitempty"`
	AcceptanceKeysSHA256       string                `json:"acceptance_keys_sha256,omitempty"`
	SchemaSHA256               string                `json:"schema_sha256,omitempty"`
	UserVersion                int                   `json:"user_version"`
	JournalMode                string                `json:"journal_mode,omitempty"`
	SenderExclusion            string                `json:"sender_exclusion"`
	InstanceVerified           bool                  `json:"instance_binding_verified_by_native_process"`
	UnsupportedWritableAllowed bool                  `json:"unsupported_writable_allowed"`
}

func publicationFloorFileIdentity(path string) (publicationFloorFile, error) {
	info, e := os.Stat(path)
	if e != nil {
		return publicationFloorFile{}, e
	}
	if !info.Mode().IsRegular() {
		return publicationFloorFile{}, fmt.Errorf("floor requires a regular database file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return publicationFloorFile{}, fmt.Errorf("floor file identity unavailable")
	}
	return publicationFloorFile{Path: path, Device: uint64(stat.Dev), Inode: uint64(stat.Ino), Size: info.Size(), Mtime: info.ModTime().UTC()}, nil
}
func floorDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
func decodePublicationFloorBinding(raw []byte) (publicationFloorBinding, error) {
	var b publicationFloorBinding
	if len(raw) == 0 || len(raw) > publicationFloorBindingBytes {
		return b, fmt.Errorf("floor binding size invalid")
	}
	// Flat string-only schema: reject duplicates and caller counts/permits.
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, e := dec.Token()
	if e != nil || tok != json.Delim('{') {
		return b, fmt.Errorf("floor binding must be an object")
	}
	seen := map[string]bool{}
	for dec.More() {
		key, e := dec.Token()
		if e != nil {
			return b, e
		}
		name, ok := key.(string)
		if !ok || seen[name] {
			return b, fmt.Errorf("floor binding duplicate key")
		}
		seen[name] = true
		value, e := dec.Token()
		if e != nil {
			return b, e
		}
		s, ok := value.(string)
		if !ok || s == "" || len(s) > 2048 {
			return b, fmt.Errorf("floor binding values invalid")
		}
	}
	if _, e = dec.Token(); e != nil {
		return b, e
	}
	if _, e = dec.Token(); e != io.EOF {
		return b, fmt.Errorf("floor binding trailing content")
	}
	dec = json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&b); e != nil {
		return b, e
	}
	id, e := uuid.Parse(b.PVCUID)
	if e != nil || id.String() != b.PVCUID || id == uuid.Nil {
		return b, fmt.Errorf("floor binding PVC UID invalid")
	}
	repo, digest, ok := strings.Cut(b.ExpectedImage, "@sha256:")
	if !ok || repo == "" || strings.ContainsAny(repo, "@ \t\r\n") || !floorDigest(digest) {
		return b, fmt.Errorf("floor requires an exact expected image digest")
	}
	if len(b.ExpectedImage) > 512 || len(b.DatabasePath) > 512 || b.Contract != publicationFloorBindingContract || b.PVCName == "" || len(b.PVCName) > 253 || !filepath.IsAbs(b.DatabasePath) || strings.ContainsAny(b.DatabasePath, "?\x00") {
		return b, fmt.Errorf("floor binding contract/path invalid")
	}
	return b, nil
}
func writePublicationFloorSummary(path, dbPath, bindingPath string, s publicationFloorSummary) error {
	raw, e := json.Marshal(s)
	if e != nil {
		return e
	}
	raw = append(raw, '\n')
	if len(raw) > publicationFloorSummaryBytes {
		return fmt.Errorf("floor summary exceeds termination-message budget")
	}
	// Never truncate the source DB/sidecars/binding, including through hard links.
	for _, protected := range []string{dbPath, dbPath + "-wal", dbPath + "-shm", dbPath + ".publication.lock", bindingPath} {
		if protected != "" && filepath.Clean(path) == filepath.Clean(protected) {
			return fmt.Errorf("floor output aliases a protected input")
		}
	}
	fd, e := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() { _ = file.Close() }()
	info, e := file.Stat()
	if e != nil {
		return e
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("floor output is not regular")
	}
	for _, protected := range []string{dbPath, dbPath + "-wal", dbPath + "-shm", dbPath + ".publication.lock", bindingPath} {
		if p, e := os.Stat(protected); e == nil && os.SameFile(info, p) {
			return fmt.Errorf("floor output shares protected input identity")
		}
	}
	if e = file.Truncate(0); e != nil {
		return e
	}
	if _, e = file.Write(raw); e != nil {
		return e
	}
	return file.Sync()
}

// This command has no config/provider/credential initialization and never
// migrates or initializes the DB. SQL is mode=ro/query_only. Whether SQLite's
// auxiliary WAL/SHM files need filesystem access is an explicit image/mount
// integration gate; this code never uses immutable/checkpoint/write fallback.
func runPublicationReaderFloor(args []string, out io.Writer) (err error) {
	if len(args) == 1 && args[0] == "--capabilities" {
		return json.NewEncoder(out).Encode(struct {
			SchemaVersion   int      `json:"schema_version"`
			ReaderProtocols []string `json:"reader_protocols"`
		}{1, []string{storage.ManualPublicationContract}})
	}

	fs := flag.NewFlagSet("publication-reader-floor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbPath := fs.String("db", "", "authoritative SQLite file")
	bindingPath := fs.String("binding-json", "", "bounded static instance JSON; /dev/stdin supported")
	podEnv := fs.String("pod-uid-env", "", "must be POD_UID injected by DownwardAPI")
	output := fs.String("output", "", "bounded metadata output, normally /dev/termination-log")
	summary := publicationFloorSummary{Contract: publicationReaderFloorContract, Status: "refused", Reason: "arguments", ObservedAt: time.Now().UTC(), ReaderCapability: storage.ManualPublicationContract, BinaryVersion: version, BinaryRevision: revision, SenderExclusion: "unknown"}
	defer func() {
		if err != nil {
			summary.Status = "refused"
		} else {
			summary.Status = "observed"
			summary.Reason = "observed_not_a_writable_permit"
		}
		if *output != "" {
			if e := writePublicationFloorSummary(*output, *dbPath, *bindingPath, summary); e != nil && err == nil {
				err = e
			}
		}
		if err != nil {
			_ = json.NewEncoder(out).Encode(summary)
		}
	}()
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 || !filepath.IsAbs(*dbPath) || *bindingPath == "" || *podEnv != "POD_UID" || strings.ContainsAny(*dbPath, "?\x00") {
		return fmt.Errorf("usage: publication-reader-floor --db ABSOLUTE_DB --binding-json INSTANCE_JSON --pod-uid-env POD_UID [--output /dev/termination-log]")
	}
	summary.Reason = "pod_identity"
	pod, e := uuid.Parse(os.Getenv(*podEnv))
	if e != nil || pod == uuid.Nil || pod.String() != os.Getenv(*podEnv) {
		return fmt.Errorf("floor POD_UID missing or invalid")
	}
	summary.PodUID = pod.String()
	summary.Reason = "binding"
	file, e := os.Open(*bindingPath)
	if e != nil {
		return e
	}
	raw, e := io.ReadAll(io.LimitReader(file, publicationFloorBindingBytes+1))
	_ = file.Close()
	if e != nil {
		return e
	}
	binding, e := decodePublicationFloorBinding(raw)
	if e != nil {
		return e
	}
	if filepath.Clean(binding.DatabasePath) != filepath.Clean(*dbPath) {
		return fmt.Errorf("floor database path differs from instance binding")
	}
	summary.ExpectedImage = binding.ExpectedImage
	summary.PVCName = binding.PVCName
	summary.PVCUID = binding.PVCUID
	summary.BindingSHA256 = storage.ManualHash(raw)
	summary.Reason = "database_identity"
	canonical, e := filepath.EvalSymlinks(*dbPath)
	if e != nil {
		return e
	}
	canonical, e = filepath.Abs(canonical)
	if e != nil {
		return e
	}
	before, e := publicationFloorFileIdentity(canonical)
	if e != nil {
		return e
	}
	if len(canonical) > 512 {
		return fmt.Errorf("floor canonical database path too long")
	}
	summary.Database = &before
	lock, e := os.Open(canonical + ".publication.lock")
	if e == nil {
		defer func() { _ = lock.Close() }()
		summary.Reason = "sender_busy"
		if e = unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB); e != nil {
			return fmt.Errorf("floor active sender exclusion unavailable: %w", e)
		}
		defer func() { _ = unix.Flock(int(lock.Fd()), unix.LOCK_UN) }()
		summary.SenderExclusion = "shared_lock_held_during_snapshot"
	} else if !os.IsNotExist(e) {
		summary.Reason = "sender_lock_unreadable"
		return e
	} else {
		summary.SenderExclusion = "lock_absent_unknown"
	}
	summary.Reason = "database_read"
	db, e := storage.OpenReadOnly(canonical)
	if e != nil {
		return e
	}
	defer func() { _ = db.Close() }()
	facts, e := db.InspectManualPublications()
	if e != nil {
		return e
	}
	summary.ObservedAt = facts.ObservedAt
	summary.ManualIntents = facts.ManualIntents
	summary.OtherModes = facts.OtherIntentModes
	summary.TypedRows = facts.TypedObjectRows
	summary.MalformedIntents = facts.MalformedIntents
	summary.OrphanRows = facts.OrphanTypedRows
	summary.ZeroManualState = facts.ZeroManualState
	summary.StateSHA256 = facts.StateSHA256
	summary.SchemaSHA256 = facts.SchemaSHA256
	summary.UserVersion = facts.UserVersion
	summary.JournalMode = facts.JournalMode
	keys := []string{}
	invalid := facts.MalformedIntents > 0 || facts.OtherIntentModes > 0 || facts.OrphanTypedRows > 0
	for _, o := range facts.Obligations {
		keys = append(keys, o.AcceptanceID)
		if o.Error != "" && o.Error != "selected_snapshot_changed" {
			invalid = true
		}
	}
	encoded, _ := json.Marshal(keys)
	summary.AcceptanceKeysSHA256 = storage.ManualHash(encoded)
	summary.Reason = "database_changed"
	after, e := publicationFloorFileIdentity(canonical)
	if e != nil {
		return e
	}
	if before != after {
		return fmt.Errorf("floor database changed during inspection")
	}
	summary.Reason = "manual_metadata_invalid"
	if invalid {
		return fmt.Errorf("floor manual/foreign metadata requires capable operator inspection")
	}
	// A valid pending acceptance, or absent old lock, does not prevent this
	// capable reader from starting recovery. Neither is permission for old code.
	detail := struct {
		Summary publicationFloorSummary         `json:"summary"`
		Facts   *storage.ManualPublicationFacts `json:"facts"`
		Binding publicationFloorBinding         `json:"instance_binding"`
	}{summary, facts, binding}
	detail.Summary.Status = "observed"
	detail.Summary.Reason = "observed_not_a_writable_permit"
	return json.NewEncoder(out).Encode(detail)
}
