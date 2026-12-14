package tester

import (
	"testing"

	"github.com/antryx/nodechecker/internal/unlock"
)

func TestMergeLiveRetryPreservesMeasurementAndExitIdentity(t *testing.T) {
	initial := NodeReport{Alive: true, LandingIP: "192.0.2.1", Region: "-", TTFBMs: 100, P95Ms: 50, P95Samples: 21, ColdTiming: ProbeTiming{TunnelMs: 80}, Unlocks: map[string]unlock.Result{"netflix": {Status: unlock.StatusError}}}
	next := NodeReport{Alive: true, LandingIP: "192.0.2.1", Region: "US", TTFBMs: 10, P95Ms: 5, P95Samples: 30, ColdTiming: ProbeTiming{TunnelMs: 8}, BandwidthMBps: 3, Truncated: true, TruncatedStage: "解锁检测", Unlocks: map[string]unlock.Result{"netflix": {Status: unlock.StatusUnlocked}}}
	mergeLiveRetry(&initial, next)
	if initial.TTFBMs != 100 || initial.P95Ms != 50 || initial.P95Samples != 21 || initial.ColdTiming.TunnelMs != 80 {
		t.Fatalf("mixed latency samples: %+v", initial)
	}
	if initial.Region != "US" || initial.BandwidthMBps != 3 || !initial.Truncated || initial.TruncatedStage != "解锁检测" || initial.Unlocks["netflix"].Status != unlock.StatusUnlocked {
		t.Fatalf("retry result missing: %+v", initial)
	}
	initial.Unlocks["netflix"] = unlock.Result{Status: unlock.StatusError}
	next.LandingIP, next.Region = "192.0.2.2", "GB"
	mergeLiveRetry(&initial, next)
	if initial.LandingIP != "192.0.2.1" || initial.Region != "US" || initial.Unlocks["netflix"].Status != unlock.StatusError {
		t.Fatalf("different exit mixed: %+v", initial)
	}
}
