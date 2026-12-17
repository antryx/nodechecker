package preflight

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func TestBatch3ProbeHostShortCircuitsFailedIP(t *testing.T) {
	deadIP := netip.MustParseAddr("192.0.2.10")
	liveIP := netip.MustParseAddr("192.0.2.11")
	var dialCount atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCount.Add(1)
		host, _, _ := net.SplitHostPort(addr)
		if host == deadIP.String() {
			return nil, errors.New("refused")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	alive, probes, anyReachable := probeHost(
		context.Background(),
		[]string{"443", "8443", "9443"},
		[]netip.Addr{deadIP, liveIP},
		dial,
		make(chan struct{}, 6),
	)
	if !anyReachable {
		t.Fatal("expected anyReachable=true when liveIP succeeds")
	}
	if !slices.Equal(alive, []netip.Addr{liveIP}) {
		t.Fatalf("alive = %v, want [%v]", alive, liveIP)
	}
	// deadIP fails on port 443 and short-circuits 8443/9443 (1 probe) + liveIP probes all 3 ports = 4 probes total.
	if probes != 4 || dialCount.Load() != 4 {
		t.Fatalf("expected 4 probes after short-circuit, got probes=%d dials=%d", probes, dialCount.Load())
	}
}

func TestBatch3SampleIPsIPv4OnlyQueriesARecord(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var mu sync.Mutex
	var qtypes []uint16
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			// Walk QNAME to read QTYPE.
			pos := 12
			for pos < n && buf[pos] != 0 {
				pos += int(buf[pos]) + 1
			}
			pos++ // null terminator
			if pos+4 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(buf[pos : pos+2])
			mu.Lock()
			qtypes = append(qtypes, qtype)
			mu.Unlock()

			// Build minimal DNS response from header + question only (stripping any EDNS0 OPT record in additional section).
			qend := pos + 4
			resp := make([]byte, 0, qend+16)
			resp = append(resp, buf[:qend]...)
			resp[2] = 0x81 // QR=1, RD=1
			resp[3] = 0x80 // RA=1, NOERROR
			resp[6], resp[7] = 0x00, 0x00
			resp[8], resp[9] = 0x00, 0x00
			resp[10], resp[11] = 0x00, 0x00
			if qtype == 1 {
				binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
				resp = append(resp, 0xc0, 0x0c)          // pointer to QNAME
				resp = append(resp, 0x00, 0x01)          // TYPE A
				resp = append(resp, 0x00, 0x01)          // CLASS IN
				resp = append(resp, 0x00, 0x00, 0x00, 60)
				resp = append(resp, 0x00, 0x04, 198, 51, 100, 7)
			}
			_, _ = conn.WriteTo(resp, addr)
		}
	}()

	got := sampleIPs(
		context.Background(),
		"v4only.example.invalid",
		[]string{conn.LocalAddr().String()},
		false,
		func(context.Context, string) ([]netip.Addr, error) { return nil, nil },
	)
	_ = conn.Close()
	<-done

	if !slices.Equal(got, []netip.Addr{netip.MustParseAddr("198.51.100.7")}) {
		t.Fatalf("sampleIPs returned %v, want [198.51.100.7]", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(qtypes) == 0 {
		t.Fatal("expected at least one DNS query")
	}
	for _, qt := range qtypes {
		if qt == 28 {
			t.Fatalf("unexpected AAAA (28) query when enableIPv6=false: qtypes=%v", qtypes)
		}
	}
}
