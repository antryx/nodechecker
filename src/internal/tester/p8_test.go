package tester

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/unlock"
)

func TestP8SpeedSuccessMarksAliveWhenLatencyDisabledSkip(t *testing.T) {
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/probe" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		buf := make([]byte, 512*1024)
		for range 8 {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	defer dlSrv.Close()

	cfg := config.DefaultConfig()
	cfg.Latency.Enabled = false
	cfg.Latency.ProbeURL = dlSrv.URL + "/probe"
	cfg.Latency.FallbackProbeURL = dlSrv.URL + "/probe"
	cfg.Latency.TimeoutMS = 1000
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.SkipIfDead = false
	cfg.SpeedTest.DownloadURL = dlSrv.URL + "/speed"
	cfg.SpeedTest.FallbackURLs = nil
	cfg.SpeedTest.DownloadMB = 4
	cfg.SpeedTest.TimeoutSec = 5
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = false

	// Use a loopback-only proxy so hard-coded landing-geo URLs cannot
	// independently satisfy Alive before the speed measurement runs.
	pHost, pPort := startLocalHTTPProxy(t)
	entry := parser.NodeEntry{
		Index:  1,
		Name:   "speed-through-local-proxy",
		Type:   "http",
		Server: pHost + ":" + strconv.Itoa(pPort),
		RawConfig: map[string]any{
			"name": "speed-through-local-proxy", "type": "http", "server": pHost, "port": pPort,
		},
	}
	runner := NewRunner(cfg)
	rep := runner.testSingleNode(context.Background(), entry)
	if !rep.Alive {
		t.Fatalf("expected Alive=true when speed download succeeded (%+v)", rep)
	}
	if rep.BandwidthMBps <= 0 {
		t.Fatalf("expected positive bandwidth, got %+v", rep)
	}
	if rep.ErrorMsg != "" || rep.FailureKind != "" {
		t.Fatalf("expected ErrorMsg/FailureKind cleared once alive, got err=%q kind=%q", rep.ErrorMsg, rep.FailureKind)
	}
}

func TestP8MergeUnlockTraceLinesMatchesMergeUnlockResults(t *testing.T) {
	dstRes := map[string]unlock.Result{
		"netflix": {PlatformID: "netflix", Status: unlock.StatusUnlocked, Region: "US"},
		"gemini":  {PlatformID: "gemini", Status: unlock.StatusError, RawValue: "-"},
		"disney":  {PlatformID: "disney", Status: unlock.StatusLocked},
	}
	srcRes := map[string]unlock.Result{
		"netflix": {PlatformID: "netflix", Status: unlock.StatusLocked, Region: "JP"},
		"gemini":  {PlatformID: "gemini", Status: unlock.StatusUnlocked, Region: "US"},
		"disney":  {PlatformID: "disney", Status: unlock.StatusError, RawValue: "-"},
		"claude":  {PlatformID: "claude", Status: unlock.StatusUnlocked, Region: "US"},
	}
	dstLines := []debuglog.UnlockTraceLine{
		{Platform: "netflix", Outcome: "unlocked", Region: "US"},
		{Platform: "gemini", Outcome: "unknown"},
		{Platform: "disney", Outcome: "restricted"},
	}
	srcLines := []debuglog.UnlockTraceLine{
		{Platform: "netflix", Outcome: "restricted", Region: "JP"},
		{Platform: "gemini", Outcome: "unlocked", Region: "US"},
		{Platform: "disney", Outcome: "unknown"},
		{Platform: "claude", Outcome: "unlocked", Region: "US"},
	}

	mergedLines := mergeUnlockTraceLines(dstLines, srcLines, dstRes, srcRes)
	mergeUnlockResults(dstRes, srcRes)

	byPID := make(map[string]debuglog.UnlockTraceLine, len(mergedLines))
	for _, l := range mergedLines {
		byPID[l.Platform] = l
	}
	if byPID["netflix"].Outcome != "unlocked" || byPID["netflix"].Region != "US" {
		t.Fatalf("netflix must keep first strong result, got %+v", byPID["netflix"])
	}
	if byPID["gemini"].Outcome != "unlocked" || byPID["gemini"].Region != "US" {
		t.Fatalf("gemini must upgrade weak->strong, got %+v", byPID["gemini"])
	}
	if byPID["disney"].Outcome != "restricted" {
		t.Fatalf("disney must not downgrade strong->weak, got %+v", byPID["disney"])
	}
	if byPID["claude"].Outcome != "unlocked" {
		t.Fatalf("claude must be appended, got %+v", byPID["claude"])
	}
	if dstRes["netflix"].Status != unlock.StatusUnlocked || dstRes["gemini"].Status != unlock.StatusUnlocked ||
		dstRes["disney"].Status != unlock.StatusLocked || dstRes["claude"].Status != unlock.StatusUnlocked {
		t.Fatalf("dstRes mismatch: %+v", dstRes)
	}

	// Verify syncCutUnlockTrace matches cutUnlockResults.
	cutMap := map[string]unlock.Result{
		"claude": {PlatformID: "claude", Status: unlock.StatusSkipped, Err: context.DeadlineExceeded},
	}
	cutUnlockResults(cutMap)
	cutLines := []debuglog.UnlockTraceLine{{Platform: "claude", Status: "网络错误", Outcome: "network_error"}}
	syncCutUnlockTrace(cutLines, cutMap)
	if cutLines[0].Outcome != "skipped" || cutLines[0].Status != "未检测" || cutLines[0].Note != nodeBudgetCutNote {
		t.Fatalf("expected budget-cut trace line synced, got %+v", cutLines[0])
	}
}
