package scraper

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/mmcdole/gofeed"
)

// expectedUpstreamStatus reports a response that means a source is down,
// blocking or rate limiting us, rather than that its scraper is broken.
func expectedUpstreamStatus(code int) bool {
	return code >= 500 || code == http.StatusForbidden || code == http.StatusRequestTimeout || code == http.StatusTooManyRequests
}

// upstreamStatus returns the HTTP status code an error carries: ours from
// statusErrorf, or gofeed's from a feed fetched with ParseURL.
func upstreamStatus(err error) (int, bool) {
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return statusErr.code, true
	}
	var feedErr gofeed.HTTPError
	if errors.As(err, &feedErr) {
		return feedErr.StatusCode, true
	}
	return 0, false
}

// httpStatusError reports an upstream response with an unsuccessful status.
// The message keeps each scraper's own wording; isExpectedUpstreamScraperError
// decides on the status code.
// ErrPollSkipped is returned by a scraper that deliberately did not contact its
// source because an earlier response told it to back off. The runner treats it
// as neither a success nor a failure for source health.
var ErrPollSkipped = errors.New("poll skipped: backing off after upstream error")

type httpStatusError struct {
	code int
	msg  string
}

func (e *httpStatusError) Error() string { return e.msg }

// statusErrorf returns an *httpStatusError for status code, with a message
// formatted as by fmt.Sprintf.
func statusErrorf(code int, format string, args ...any) error {
	return &httpStatusError{code: code, msg: fmt.Sprintf(format, args...)}
}
