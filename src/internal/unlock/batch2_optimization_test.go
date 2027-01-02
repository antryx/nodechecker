package unlock

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDoRequestReadHeadersTruncated(t *testing.T) {
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exact":
			_, _ = io.WriteString(w, strings.Repeat("a", 128))
		case "/over":
			_, _ = io.WriteString(w, strings.Repeat("b", 129))
		}
	}))
	cli := &http.Client{Transport: tr}

	code, _, body, _, trunc, err := doRequestReadHeadersTruncated(context.Background(), cli, http.MethodGet, "https://example.test/exact", nil, nil, 128)
	if err != nil || code != http.StatusOK || trunc || len(body) != 128 {
		t.Fatalf("exact got code=%d len=%d trunc=%v err=%v", code, len(body), trunc, err)
	}

	code, _, body, _, trunc, err = doRequestReadHeadersTruncated(context.Background(), cli, http.MethodGet, "https://example.test/over", nil, nil, 128)
	if err != nil || code != http.StatusOK || !trunc || len(body) != 128 {
		t.Fatalf("over got code=%d len=%d trunc=%v err=%v", code, len(body), trunc, err)
	}
}
