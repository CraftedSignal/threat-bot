package main

import (
	"strings"
	"testing"
)

func TestConfigurationRejectsUnsafeOriginBucketAndPort(t *testing.T) {
	for _, tc := range []struct{ name, key, value string }{{"origin", "FEED_ORIGIN", "http://example.test"}, {"bucket", "FEED_BUCKET", "bucket/other"}, {"port", "PORT", "0"}, {"port overflow", "PORT", "65536"}, {"port injection", "PORT", "8080:host"}, {"missing bucket", "FEED_BUCKET", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string]string{"FEED_ORIGIN": "https://feed.example", "FEED_BUCKET": "feed-test", "PORT": "8080"}
			values[tc.key] = tc.value
			if _, err := configuration(func(s string) string { return values[s] }); err == nil {
				t.Fatal("accepted unsafe configuration")
			}
		})
	}
}
func TestConfigurationUsesExplicitOriginAndDefaultPort(t *testing.T) {
	c, err := configuration(func(s string) string {
		return map[string]string{"FEED_ORIGIN": "https://feed.example/", "FEED_BUCKET": "feed-test"}[s]
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.origin != "https://feed.example" || c.bucket != "feed-test" || c.address != ":8080" {
		t.Fatal(c)
	}
	if strings.Contains(c.origin, "localhost") {
		t.Fatal("implicit origin")
	}
}
