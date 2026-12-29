package main

// Offline native transport fixture only; not shipped product code.
import (
	"fmt"
	"net/http"
	"net/url"
	"os"
)

type manualNativeCLITransport struct {
	base     http.RoundTripper
	endpoint *url.URL
}

func (t manualNativeCLITransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "api.github.com" {
		return nil, fmt.Errorf("private native fixture forbids external transport host")
	}
	c := r.Clone(r.Context())
	u := *r.URL
	u.Host = t.endpoint.Host
	u.Scheme = t.endpoint.Scheme
	c.URL = &u
	c.Host = ""
	return t.base.RoundTrip(c)
}
func init() {
	if raw := os.Getenv("MANUAL_NATIVE_GIT_URL"); raw != "" {
		u, e := url.Parse(raw)
		if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
			panic("private native fixture requires loopback")
		}
		http.DefaultTransport = manualNativeCLITransport{http.DefaultTransport, u}
	}
}
