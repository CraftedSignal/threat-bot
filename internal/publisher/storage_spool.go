package publisher

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

const spoolOwnerFile = ".owner.json"

type spoolNamespace struct {
	dir               *os.File
	path, journalHash string
}
type publicationSpool struct {
	namespace *spoolNamespace
	dir       *os.File
	id, path  string
}

type spoolOwner struct {
	Schema        string `json:"schema"`
	JournalSHA256 string `json:"journal_sha256"`
	AttemptID     string `json:"attempt_id,omitempty"`
}

func spoolOwnerBytes(hash, id string) []byte {
	raw, _ := json.Marshal(spoolOwner{"publisher-spool-v1", hash, id})
	return raw
}
func spoolAttemptMarker(id string) string { return ".owner-" + id + ".json" }
func canonicalSpoolID(id string) bool {
	v, err := uuid.Parse(id)
	return err == nil && v.String() == id
}

// All destructive operations are descriptor-relative and never follow a
// namespace, attempt, marker or content symlink. The caller must hold the exact
// canonical DB's publication lock for the entire namespace/spool lifetime.
func openSpoolAt(parent *os.File, name string, flags int, mode uint32) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW, mode)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}
func openSpoolDirectory(parent *os.File, name string) (*os.File, error) {
	f, err := openSpoolAt(parent, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		discardClose(f)
		return nil, fmt.Errorf("spool directory must be private: %s", name)
	}
	return f, nil
}
func writeSpoolOwner(dir *os.File, name string, raw []byte) error {
	f, err := openSpoolAt(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(raw)
	syncErr := f.Sync()
	return errors.Join(writeErr, syncErr, f.Close())
}
func verifiedSpoolOwner(dir *os.File, name string, want []byte) (bool, error) {
	f, err := openSpoolAt(dir, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ELOOP) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer discardClose(f)
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != int64(len(want)) {
		return false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	return bytes.Equal(raw, want), err
}
func (p *Publisher) openSpoolNamespace(create bool) (*spoolNamespace, error) {
	journal, err := p.journal.PublicationJournalPath()
	if err != nil {
		return nil, err
	}
	parent, err := os.Open(filepath.Dir(journal))
	if err != nil {
		return nil, err
	}
	defer discardClose(parent)
	hash := ComputeChecksum([]byte(journal))
	name := ".publication-spool-" + hash
	created := false
	if create {
		err = unix.Mkdirat(int(parent.Fd()), name, 0700)
		created = err == nil
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, fmt.Errorf("creating spool namespace: %w", err)
		}
	}
	dir, err := openSpoolDirectory(parent, name)
	if !create && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("opening spool namespace: %w", err)
	}
	ns := &spoolNamespace{dir: dir, path: filepath.Join(filepath.Dir(journal), name), journalHash: hash}
	if created {
		if err = writeSpoolOwner(dir, spoolOwnerFile, spoolOwnerBytes(hash, "")); err != nil {
			discardClose(dir)
			return nil, fmt.Errorf("writing spool namespace owner: %w", err)
		}
	}
	owned, err := verifiedSpoolOwner(dir, spoolOwnerFile, spoolOwnerBytes(hash, ""))
	if err != nil || !owned {
		discardClose(dir)
		return nil, fmt.Errorf("unverified spool namespace ownership: %w", errors.Join(err, errors.New("owner mismatch")))
	}
	return ns, nil
}
func (p *Publisher) newPublicationSpool(id string) (*publicationSpool, error) {
	if !canonicalSpoolID(id) {
		return nil, fmt.Errorf("invalid spool attempt identity")
	}
	ns, err := p.openSpoolNamespace(true)
	if err != nil {
		return nil, err
	}
	// The marker is outside the body directory. It remains through removal of
	// the last body and rmdir, so a crash cannot strand an unmarked body tree.
	if err = writeSpoolOwner(ns.dir, spoolAttemptMarker(id), spoolOwnerBytes(ns.journalHash, id)); err != nil {
		discardClose(ns.dir)
		return nil, fmt.Errorf("writing spool attempt owner: %w", err)
	}
	if err = unix.Mkdirat(int(ns.dir.Fd()), id, 0700); err != nil {
		discardClose(ns.dir)
		return nil, fmt.Errorf("creating spool attempt: %w", err)
	}
	dir, err := openSpoolDirectory(ns.dir, id)
	if err != nil {
		discardClose(ns.dir)
		return nil, err
	}
	return &publicationSpool{namespace: ns, dir: dir, id: id, path: filepath.Join(ns.path, id)}, nil
}

// cleanupSpoolAttempt removes only an exactly marked attempt, and only when
// every contained name is a private regular content-hash file. Hash-named
// partial writes are owned transient bytes too; durable recovery uses Stage
// references, never their contents. Foreign/malformed entries preserve the tree.
func cleanupSpoolAttempt(ns *spoolNamespace, id string) (bool, error) {
	owned, err := verifiedSpoolOwner(ns.dir, spoolAttemptMarker(id), spoolOwnerBytes(ns.journalHash, id))
	if err != nil || !owned {
		return false, err
	}
	dir, err := openSpoolDirectory(ns.dir, id)
	if errors.Is(err, os.ErrNotExist) {
		return true, unix.Unlinkat(int(ns.dir.Fd()), spoolAttemptMarker(id), 0)
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer discardClose(dir)
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if !feedrelease.ValidHash(entry.Name()) {
			return false, nil
		}
		file, e := openSpoolAt(dir, entry.Name(), unix.O_RDONLY|unix.O_NONBLOCK, 0)
		if errors.Is(e, unix.ELOOP) {
			return false, nil
		}
		if e != nil {
			return false, e
		}
		info, e := file.Stat()
		discardClose(file)
		if e != nil {
			return false, e
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return false, nil
		}
	}
	for _, entry := range entries {
		if err = unix.Unlinkat(int(dir.Fd()), entry.Name(), 0); err != nil {
			return false, err
		}
	}
	if err = unix.Unlinkat(int(ns.dir.Fd()), id, unix.AT_REMOVEDIR); err != nil {
		return false, err
	}
	return true, unix.Unlinkat(int(ns.dir.Fd()), spoolAttemptMarker(id), 0)
}
func (p *Publisher) cleanupInactiveSpools() error {
	ns, err := p.openSpoolNamespace(false)
	if err != nil || ns == nil {
		return err
	}
	defer discardClose(ns.dir)
	entries, err := ns.dir.ReadDir(-1)
	if err != nil {
		return err
	}
	ids := map[string]bool{}
	for _, entry := range entries {
		id := entry.Name()
		if strings.HasPrefix(id, ".owner-") && strings.HasSuffix(id, ".json") {
			id = strings.TrimSuffix(strings.TrimPrefix(id, ".owner-"), ".json")
		}
		if canonicalSpoolID(id) {
			ids[id] = true
		}
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	for _, id := range ordered {
		if _, err = cleanupSpoolAttempt(ns, id); err != nil {
			return fmt.Errorf("reclaiming owned spool %s: %w", id, err)
		}
	}
	return nil
}
func (p *Publisher) closePublicationSpool(spool *publicationSpool) {
	if _, err := cleanupSpoolAttempt(spool.namespace, spool.id); err != nil {
		p.logger.Warn("removing owned publication spool", "error", err)
	}
	discardClose(spool.dir)
	discardClose(spool.namespace.dir)
}
