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
		tr := b5RoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				Body:          io.NopCloser(strings.NewReader(body)),
				ContentLength: -1,
				Request:       req,
			}, nil
		})
		env := &SharedEnv{BaseTransport: tr}
		return probeNetflixTitle(context.Background(), env.NewClient(3), netflixTitleSpec{id: "70143836", kind: netflixLicensedTitle})
	}

	exact := prefix + strings.Repeat(" ", maxNetflixBody-len(prefix))
	if got := probe(exact); got.code != "ok" || got.status != http.StatusOK || got.err != nil {
		t.Fatalf("exact-limit complete body was rejected: code=%q status=%d err=%v", got.code, got.status, got.err)
	}

	over := prefix + strings.Repeat(" ", maxNetflixBody+1-len(prefix))
	if got := probe(over); got.code != "truncated" || got.err == nil {
		t.Fatalf("actual extra byte was not marked truncated: code=%q status=%d err=%v", got.code, got.status, got.err)
	}
}
