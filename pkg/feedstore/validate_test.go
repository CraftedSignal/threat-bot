package feedstore

import (
	"fmt"
	"strings"
	"testing"
)

func TestReferenceAndPaths(t *testing.T) {
	r := Ref{SHA256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", Size: 5}
	if err := verify(r, []byte("hello"), MaxArtifact); err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{[]byte("hellO"), []byte("hello!")} {
		if verify(r, b, MaxArtifact) == nil {
			t.Fatalf("accepted %q", b)
		}
	}
	for _, p := range []string{"", "/a", "../a", "a/../b", "a\\b", "a\x00b", "a//b"} {
		if validPath(p) == nil {
			t.Errorf("accepted %q", p)
		}
	}
	if validPath("briefs/a.json") != nil {
		t.Fatal("rejected valid path")
	}
}

func TestStrictMetadata(t *testing.T) {
	for _, body := range []string{
		`{"schema":"feedstore-head-v1","schema":"feedstore-head-v1","namespace":"feed","sequence":1,"root":{"sha256":"` + strings.Repeat("a", 64) + `","size":5}}`,
		`{"schema":"wrong","namespace":"feed","sequence":1,"root":{"sha256":"` + strings.Repeat("a", 64) + `","size":5}}`,
		`{"schema":"feedstore-head-v1","namespace":"feed","sequence":1,"root":{"sha256":"` + strings.Repeat("a", 64) + `","size":5}} {}`,
	} {
		var h Head
		if decode([]byte(body), &h, MaxMetadata) == nil && validateHead(h, Feed) == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestMetadataRequiresAllFields(t *testing.T) {
	body := `{"schema":"feedstore-root-v1","namespace":"feed","sequence":1,"operation":{"id":"fixture","payload_sha256":"` + strings.Repeat("0", 64) + `"},"shards":{}}`
	var r Root
	if decode([]byte(body), &r, MaxMetadata) == nil && validateRoot(r, Feed) == nil {
		t.Fatal("accepted missing previous and source fields")
	}
}

func TestShardEntryCountBound(t *testing.T) {
	s := Shard{Schema: "feedstore-shard-v1", Namespace: Feed, Index: "00", Entries: make(map[string]Entry, MaxShardEntries+1)}
	for i := 0; i <= MaxShardEntries; i++ {
		s.Entries[fmt.Sprintf("path%d", i)] = Entry{}
	}
	if err := validateShard(s, Feed, "00"); err == nil || !strings.Contains(err.Error(), "entry count") {
		t.Fatalf("expected entry count failure: %v", err)
	}
}

func TestPathLengthBound(t *testing.T) {
	if err := validPath(strings.Repeat("a", 4097)); err == nil {
		t.Fatal("accepted path over 4096 bytes")
	}
}
func TestLiteralFixture(t *testing.T) {
	shard := []byte(`{"schema":"feedstore-shard-v1","namespace":"feed","index":"ca","entries":{"a":{"ref":{"sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","size":5},"media_type":"text/plain","kind":"feed-metadata"}}}`)
	root := []byte(`{"schema":"feedstore-root-v1","namespace":"feed","sequence":1,"previous":null,"operation":{"id":"fixture","payload_sha256":"0000000000000000000000000000000000000000000000000000000000000000"},"source":null,"shards":{"ca":{"sha256":"8c1d42f14001e230cb49bcdb6b7cc76b381af95627b179ccdc8cd8ec76f839d4","size":223}}}`)
	head := []byte(`{"schema":"feedstore-head-v1","namespace":"feed","sequence":1,"root":{"sha256":"adfe8fca5bbe6c7e3ea9e51ab03e8d689468b7d44a3448fcde8baf995c51ead6","size":310}}`)
	for _, x := range []struct {
		b   []byte
		ref Ref
	}{{shard, Ref{"8c1d42f14001e230cb49bcdb6b7cc76b381af95627b179ccdc8cd8ec76f839d4", 223}}, {root, Ref{"adfe8fca5bbe6c7e3ea9e51ab03e8d689468b7d44a3448fcde8baf995c51ead6", 310}}, {head, Ref{"a0849d5acf04fcfac03ef17ba74d896010ab514d4464df55dc1ae3cd6a8ee240", 158}}} {
		if err := verify(x.ref, x.b, MaxShard); err != nil {
			t.Fatal(err)
		}
	}
	var s Shard
	var r Root
	var h Head
	if e := decode(shard, &s, MaxShard); e != nil {
		t.Fatal(e)
	}
	if e := validateShard(s, Feed, "ca"); e != nil {
		t.Fatal(e)
	}
	if e := decode(root, &r, MaxMetadata); e != nil {
		t.Fatal(e)
	}
	if e := validateRoot(r, Feed); e != nil {
		t.Fatal(e)
	}
	if e := decode(head, &h, MaxMetadata); e != nil {
		t.Fatal(e)
	}
	if e := validateHead(h, Feed); e != nil {
		t.Fatal(e)
	}
}

func TestWrongShardAndInvalidKind(t *testing.T) {
	good := Entry{Ref: Ref{"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", 5}, MediaType: "text/plain", Kind: "public-input"}
	s := Shard{Schema: "feedstore-shard-v1", Namespace: Feed, Index: "00", Entries: map[string]Entry{"a": good}}
	if validateShard(s, Feed, "00") == nil {
		t.Fatal("wrong shard accepted")
	}
	good.Kind = "raw"
	if validateEntry(good, Feed) == nil {
		t.Fatal("invalid kind accepted")
	}
}

func TestPathsRejectASCIIControls(t *testing.T) {
	for i := 0; i < 32; i++ {
		p := "folder/" + string(rune(i)) + "file"
		if err := validPath(p); err == nil {
			t.Errorf("accepted control U+%04X", i)
		}
	}
	if err := validPath("folder/\x7ffile"); err == nil {
		t.Error("accepted DEL")
	}
	for _, p := range []string{"actors/jorge-gonzález-milla/index.html", "literal/%2e%2e/file"} {
		if err := validPath(p); err != nil {
			t.Errorf("rejected %q: %v", p, err)
		}
	}
}
