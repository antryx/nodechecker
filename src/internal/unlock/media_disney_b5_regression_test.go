package unlock

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestB5DisneyInvalidCountryPlaceholderDoesNotBlockValidCountry(t *testing.T) {
	body := []byte(`{
		"data":{"registerDevice":{"session":{"inSupportedLocation":true,"location":{"countryCode":"US"}}}},
		"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"not-a-country"}}}}
	}`)
	view, parsed := parseDisneySessionJSON(body, false)
	if !parsed {
		t.Fatal("session fixture must parse")
	}
	if view.CountryState != "ok" || view.Country != "US" {
		t.Fatalf("invalid placeholder blocked valid country: state=%q country=%q", view.CountryState, view.Country)
	}
}

func TestB5DisneyConflictSurvivesWebAnomalyAndReadSuccess(t *testing.T) {
	positive := func(cc string) disneyAPIProbe {
		p := emptyDisneyAPI("session_ok")
		p.attempted = true
		p.sup = "t"
		p.cc = cc
		p.ccState = "ok"
		p.minted = "acc"
		return p
	}
	pub := emptyDisneyAPI("pub_ok")
	pub.attempted = true
	got := evaluateDisney(context.Background(), disneyProbeSet{
		web:        disneyWebProbe{code: "ok", identity: true, unavailPath: true, regionCC: "US", cnbl: "1"},
		reg:        positive("US"),
		reg2:       positive("CA"),
		retriedKey: true,
		pub:        pub,
	})
	if got.Status != StatusError || got.Reason != "region_conflict" {
		t.Fatalf("cross-API conflict was hidden by web anomaly: %+v", got)
	}
}

func TestB5DisneyNegativePageSignalsAreNotSupportedMarketHints(t *testing.T) {
	base := disneyWebProbe{code: "ok", identity: true, regionCC: "US", cnbl: "1"}
	if !base.supportedMarketHint() {
		t.Fatal("ordinary identified market page should remain a supporting hint")
	}
	for name, mutate := range map[string]func(*disneyWebProbe){
		"preview":         func(p *disneyWebProbe) { p.previewPath = true },
		"embedded denial": func(p *disneyWebProbe) { p.embedFalse = true },
	} {
		t.Run(name, func(t *testing.T) {
			web := base
			mutate(&web)
			if web.supportedMarketHint() {
				t.Fatal("negative page signal must not count as supported-market evidence")
			}
			reg := emptyDisneyAPI("loc_forbidden")
			reg.attempted = true
			reg.cc = "US"
			reg.ccState = "ok"
			got := evaluateDisney(context.Background(), disneyProbeSet{web: web, reg: reg, pub: emptyDisneyAPI("skip")})
			if got.Status != StatusLocked || got.Reason != "forbidden_location" {
				t.Fatalf("negative page signal changed refusal attribution: %+v", got)
			}
		})
	}
}

func TestB5DisneyRateLimitDoesNotInheritTimeoutCause(t *testing.T) {
	rateErr := errors.New("rate limited")
	reg := emptyDisneyAPI("timeout")
	reg.attempted = true
	reg.err = context.DeadlineExceeded
	pub := emptyDisneyAPI("rate_limited")
	pub.attempted = true
	pub.err = rateErr
	got := evaluateDisney(context.Background(), disneyProbeSet{
		web: emptyDisneyWeb("none"), reg: reg, pub: pub,
	})
	if got.Reason != "rate_limited" {
		t.Fatalf("reason=%q, want rate_limited", got.Reason)
	}
	if !errors.Is(got.Err, rateErr) || errors.Is(got.Err, context.DeadlineExceeded) {
		t.Fatalf("rate-limit result inherited unrelated timeout cause: %+v", got.Err)
	}
}

type disneyTruncatedRoundTripper struct{}

func (disneyTruncatedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(strings.Repeat("x", maxDisneyAPIBody+1))),
		Request:    req,
	}, nil
}

func TestB5DisneyNonJSONTruncationIsConsistent(t *testing.T) {
	cli := &http.Client{Transport: disneyTruncatedRoundTripper{}}
	dev, tok, gql := probeDisneyLegacy(context.Background(), cli, disneyBrowserPubKey, "builtin", "client")
	if dev.code != "truncated" || !errors.Is(dev.err, io.ErrUnexpectedEOF) {
		t.Fatalf("legacy devices truncation was lost: code=%q err=%v", dev.code, dev.err)
	}
	if tok.code != "skip" || gql.code != "skip" {
		t.Fatalf("truncated devices response should stop legacy chain: tok=%q gql=%q", tok.code, gql.code)
	}

	p := parseDisneyTokenExchange(disneyHTTP{
		status: http.StatusOK, code: "ok", body: []byte("not JSON"), truncated: true,
	}, "builtin")
	if p.code != "truncated" || !errors.Is(p.err, io.ErrUnexpectedEOF) {
		t.Fatalf("token exchange truncation was lost: code=%q err=%v", p.code, p.err)
	}
}
