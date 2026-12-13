package webpublication

import (
	"encoding/json"
	"errors"
	"github.com/craftedsignal/threat-bot/internal/feedrenderer"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"io"
	"os"
	"strings"
	"testing"
)

func TestReviewNativeRendererInventoryOrder(t *testing.T) {
	f := newFixture(t)
	_, err := f.preparedEdit("native-order", map[string]string{"index.html": "first", "tags/acme/index.html": "acme", "tags/acme-inc/index.html": "acme-inc"}, func(r *feedrenderer.Report, _ string) {
		byPath := map[string]feedrenderer.File{}
		for _, v := range r.Files {
			byPath[v.Path] = v
		}
		r.Files = []feedrenderer.File{byPath["index.html"], byPath["tags/acme/index.html"], byPath["tags/acme-inc/index.html"]}
	})
	if err != nil {
		t.Fatalf("valid native traversal order rejected: %v", err)
	}
}

func TestReviewMalformedCompleteReportsHold(t *testing.T) {
	for _, mode := range []string{"negative-counts", "invalid-digests", "incoherent-mappings", "invalid-stix-inventory", "invalid-output-mime", "mismatched-output-mime"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			ref, e := f.prepared("original", map[string]string{"index.html": "first"})
			if e != nil {
				t.Fatal(e)
			}
			r := f.load(ref)
			r.ID = "stored-malformed"
			switch mode {
			case "negative-counts":
				r.Report.Pages = -1
				r.Report.Terms = -5
				r.Report.Briefs = -100
				r.Report.NativeOutputs = -2
			case "invalid-digests":
				r.Report.DiscoverySHA256 = "bad"
				r.Report.MembershipSHA256 = "bad"
			case "incoherent-mappings":
				r.Report.Mappings = []feedrenderer.RouteMapping{{Path: "garbage", URL: "https://wrong.invalid/"}}
			case "invalid-stix-inventory":
				r.Report.STIXInputs = []feedrenderer.STIXInput{{File: feedrenderer.File{Path: "../outside", SHA256: "bad", Size: -1}, Reports: -5}}
			case "invalid-output-mime":
				r.Report.Files[0].MediaType = "garbage"
				r.Desired[0].Entry.MediaType = "garbage"
			case "mismatched-output-mime":
				r.Report.Files[0].MediaType = "text/plain; charset=utf-8"
				r.Desired[0].Entry.MediaType = "text/plain; charset=utf-8"
			}
			raw, e := json.Marshal(r)
			if e != nil {
				t.Fatal(e)
			}
			badRef, e := f.store.WriteWebControl(f.ctx, raw)
			if e != nil {
				t.Fatal(e)
			}
			if e = f.store.SealWebOperation(f.ctx, r.ID, badRef, hashJSON(f.c.Policy)); e != nil {
				t.Fatal(e)
			}
			f.newJournal()
			out, e := f.c.Resume(f.ctx, r.ID)
			if e == nil {
				t.Fatalf("malformed stored report published: outcome=%+v", out)
			}
		})
	}
}

func TestReviewTerminalReceiptRequiresCanonicalCommit(t *testing.T) {
	f := newFixture(t)
	ref, e := f.prepared("uncommitted", map[string]string{"index.html": "first"})
	if e != nil {
		t.Fatal(e)
	}
	f.backend.holdCAS = true
	out, e := f.c.Resume(f.ctx, "uncommitted")
	if !errors.Is(e, feedstore.ErrUnknown) {
		t.Fatalf("fixture unknown: %+v %v", out, e)
	}
	if _, _, e = f.store.ReadHead(f.ctx, feedstore.Web); !errors.Is(e, feedstore.ErrNotFound) {
		t.Fatalf("fixture unexpectedly committed: %v", e)
	}
	claimed := out
	claimed.Status = "committed"
	raw, e := json.Marshal(receipt{Recipe: ref, Outcome: claimed})
	if e != nil {
		t.Fatal(e)
	}
	if e = f.db.ConfirmPublicationAttempt("uncommitted", raw); e != nil {
		t.Fatal(e)
	}
	if e = f.db.CompletePublicationAttempt("uncommitted"); e != nil {
		t.Fatal(e)
	}
	result, e := f.c.Resume(f.ctx, "uncommitted")
	if e == nil {
		t.Fatalf("accepted false terminal commitment with no Web head: %+v", result)
	}
}

func TestReviewPreparationFailureLeavesNoRecovery(t *testing.T) {
	f := newFixture(t)
	f.c.Policy.Revision = strings.Repeat("a", 40)
	_, err := f.c.Prepare(f.ctx, PrepareInputs{ID: "bad-options"})
	if err == nil {
		t.Fatal("fixture unexpectedly rendered")
	}
	a, e := f.db.LoadPublicationAttempt("web", "bad-options")
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("first Prepare failed: %v; journal state=%s", err, a.State)
	_, resumeErr := f.c.Resume(f.ctx, "bad-options")
	_, nextErr := f.c.Prepare(f.ctx, PrepareInputs{ID: "next-operation"})
	t.Logf("Resume=%v; next Prepare=%v", resumeErr, nextErr)
	if errors.Is(nextErr, storage.ErrPublicationBusy) {
		t.Fatalf("ordinary rejected options left permanent busy row and no resumable recipe: %v", resumeErr)
	}
}

func TestReviewKnownConflictFreesJournalForNextOperation(t *testing.T) {
	f := newFixture(t)
	if _, e := f.prepared("loser", map[string]string{"index.html": "loser"}); e != nil {
		t.Fatal(e)
	}
	losingDB := f.db
	f.newJournal()
	if _, e := f.prepared("winner", map[string]string{"index.html": "winner"}); e != nil {
		t.Fatal(e)
	}
	if _, e := f.c.Resume(f.ctx, "winner"); e != nil {
		t.Fatal(e)
	}
	f.db = losingDB
	f.c.Journal = losingDB
	out, e := f.c.Resume(f.ctx, "loser")
	if !errors.Is(e, feedstore.ErrConflict) {
		t.Fatalf("fixture expected known conflict: %+v %v", out, e)
	}
	a, e := f.db.LoadPublicationAttempt("web", "loser")
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.c.Prepare(f.ctx, PrepareInputs{ID: "next-operation"})
	t.Logf("proven losing CAS journal state=%s; next Prepare=%v", a.State, e)
	if errors.Is(e, storage.ErrPublicationBusy) {
		t.Fatal("known noncommit permanently blocks the next publication")
	}
}

func TestReviewedPhysicalReportStructure(t *testing.T) {
	name := os.Getenv("TEST_WEB_PUBLICATION_REPORT")
	if name == "" {
		t.Skip("set TEST_WEB_PUBLICATION_REPORT to an independently verified complete report")
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var r feedrenderer.Report
	d := json.NewDecoder(io.LimitReader(f, feedstore.MaxWebControl+1))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		t.Fatal(err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		t.Fatal("trailing report")
	}
	if err := validateFiles(r.Inputs, false); err != nil {
		t.Fatal(err)
	}
	if err := validateFiles(r.Files, true); err != nil {
		t.Fatal(err)
	}
	if err := validateCompleteReport(r); err != nil {
		t.Fatal(err)
	}
}
