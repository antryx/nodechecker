package unlock

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// B5-BUG-23: strings.Reader returns the final bytes with a nil error and EOF
// on the next read, which is the boundary case the old loop misclassified.
func TestB5NetflixExactBodyLimitIsNotTruncated(t *testing.T) {
	prefix := `<html><head><meta property="og:title" content="Show"><meta property="og:url" content="https://www.netflix.com/title/70143836"></head><body>`
	probe := func(body string) netflixTitleProbe {
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			// Flush before the body so the response has no reliable encoded
			// Content-Length; the streaming boundary must decide truncation.
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, body)
		}))
		return probeNetflixTitle(context.Background(), &http.Client{Transport: tr}, netflixTitleSpec{id: "70143836", kind: netflixLicensedTitle})
	}

	exact := prefix + strings.Repeat(" ", maxNetflixBody-len(prefix))
	if got := probe(exact); got.code != "ok_meta" || got.status != http.StatusOK || got.err != nil {
		t.Fatalf("exact-limit complete body was rejected: code=%q status=%d err=%v", got.code, got.status, got.err)
	}

	over := prefix + strings.Repeat(" ", maxNetflixBody+1-len(prefix))
	if got := probe(over); got.code != "truncated" || got.err == nil {
		t.Fatalf("actual extra byte was not marked truncated: code=%q status=%d err=%v", got.code, got.status, got.err)
	}
}
