package feedreader

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// gzipQuality honors explicit exclusions over wildcards. An explicit identity
// preference wins; otherwise the usual browser gzip request selects compression.
func gzipQuality(header string) bool {
	gzipQ, wildQ, identityQ := -1.0, -1.0, -1.0
	for _, part := range strings.Split(header, ",") {
		bits := strings.Split(part, ";")
		coding := strings.ToLower(strings.TrimSpace(bits[0]))
		q := 1.0
		valid := true
		for _, p := range bits[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if !ok || strings.ToLower(k) != "q" {
				valid = false
				break
			}
			n, e := strconv.ParseFloat(v, 64)
			if e != nil || n < 0 || n > 1 {
				valid = false
				break
			}
			q = n
		}
		if !valid {
			q = 0
		}
		switch coding {
		case "gzip":
			gzipQ = q
		case "*":
			wildQ = q
		case "identity":
			identityQ = q
		}
	}
	if gzipQ < 0 {
		gzipQ = wildQ
	}
	return gzipQ > 0 && (identityQ < 0 || gzipQ >= identityQ)
}
func serveBytes(w http.ResponseWriter, r *http.Request, name, media string, b []byte, tag, cache string) {
	w.Header().Set("Vary", "Accept-Encoding")
	if r.Header.Get("Range") == "" && gzipQuality(r.Header.Get("Accept-Encoding")) {
		var compressed bytes.Buffer
		z := gzip.NewWriter(&compressed)
		_, _ = z.Write(b)
		_ = z.Close()
		b = compressed.Bytes()
		tag += "-gzip-" + digest(b)
		w.Header().Set("Content-Encoding", "gzip")
	}
	w.Header().Set("ETag", strconv.Quote(tag))
	w.Header().Set("Cache-Control", cache)
	w.Header().Set("Content-Type", media)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// All source bytes and the chosen representation exist before ServeContent
	// evaluates preconditions, HEAD and Range or writes any successful headers.
	http.ServeContent(&contentWriter{ResponseWriter: w}, r, name, time.Time{}, bytes.NewReader(b))
}

// ServeContent owns precondition and range errors. They must never inherit an
// immutable success cache policy, including when a framework strips headers.
type contentWriter struct {
	http.ResponseWriter
	suppressBody bool
}

func (w *contentWriter) WriteHeader(status int) {
	if status >= 400 {
		w.suppressBody = true
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Del("ETag")
		w.Header().Del("Content-Encoding")
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *contentWriter) Write(b []byte) (int, error) {
	if w.suppressBody {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}
