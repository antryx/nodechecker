package tester

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/proxyclient"
)

func fixedBaselineRawSpeedResponse(t *testing.T, payload []byte, declaredLength int, reset bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		_ = req.Body.Close()
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", declaredLength)
		_, _ = conn.Write(payload)
		if reset {
			if tcp, ok := conn.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0)
			}
		}
	}()
	return "http://" + ln.Addr().String()
}

func TestFixedBaselineM01EmptyStreamDoesNotDragAcceptedTransferWindow(t *testing.T) {
	payload := bytes.Repeat([]byte("D"), 64*1024)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			// 先发送一个干净但延迟的空响应；旧实现会把它计入 okCount
			// 和 lastAcceptedEnd，从而把有效流的测速拉低。
			time.Sleep(time.Second)
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	res := (&Runner{}).tryDownloadStreamsDetailed(
		context.Background(), pc, srv.URL, int64(len(payload)), 2, 3*time.Second, 2*time.Second,
	)
	if !res.ok || res.mbps <= 0 {
		t.Fatalf("one valid stream should succeed despite an empty peer: %+v", res)
	}
	if res.transferMs >= 700 {
		t.Fatalf("empty stream extended accepted transfer window: %+v", res)
	}
}

func TestFixedBaselineH03TruncatedDownloadIsNotSpeedSuccess(t *testing.T) {
	payload := bytes.Repeat([]byte("D"), 64*1024)
	for _, tc := range []struct {
		name           string
		declaredLength int
		reset          bool
		wantOK         bool
	}{
		{name: "clean EOF", declaredLength: len(payload), wantOK: true},
		{name: "unexpected EOF", declaredLength: len(payload) + 1},
		{name: "connection reset", declaredLength: len(payload) + 1, reset: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := fixedBaselineRawSpeedResponse(t, payload, tc.declaredLength, tc.reset)
			pc := &proxyclient.Client{Transport: &http.Transport{}}
			defer pc.Transport.CloseIdleConnections()
			res := (&Runner{}).tryDownloadStreamsDetailed(context.Background(), pc, url, int64(len(payload)+1024), 1, 2*time.Second, 500*time.Millisecond)
			if res.ok != tc.wantOK || (tc.wantOK && res.mbps <= 0) || (!tc.wantOK && res.mbps != 0) {
				t.Fatalf("download integrity result = %+v, want ok=%v", res, tc.wantOK)
			}
		})
	}
}
