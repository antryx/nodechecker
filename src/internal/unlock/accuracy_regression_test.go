package unlock

import (
	"context"
	"errors"
	"testing"
)

func TestNormalizeUncertainReason(t *testing.T) {
	for _, tc := range []struct {
		res  Result
		want string
	}{
		{Result{Status: StatusError, RawValue: "未知"}, "insufficient_evidence"},
		{Result{Status: StatusError, RawValue: "未核全", Reason: "risk_partial"}, "insufficient_evidence"},
		{Result{Status: StatusError, RawValue: "-", Err: errIPIntelUnavailable}, "request_error"},
		{Result{Status: StatusError, Err: context.DeadlineExceeded}, "timeout"},
		{Result{Status: StatusError, Reason: "challenge"}, "challenge"},
		{Result{Status: StatusError, Reason: "rate_limited"}, "challenge"},
		{Result{Status: StatusError, Reason: "http_error"}, "request_error"},
		{Result{Status: StatusError, Reason: "ip_source_conflict"}, "insufficient_evidence"},
		{Result{Status: StatusError, Err: errors.New("TLS handshake timeout")}, "timeout"},
		{Result{Status: StatusError, Err: errors.New("read: connection reset by peer")}, "request_error"},
		{Result{Status: StatusError, Err: errors.New("403 Forbidden")}, "challenge"},
	} {
		if got := normalizeUncertainReason(tc.res); got != tc.want {
			t.Errorf("normalizeUncertainReason(%+v) = %q, want %q", tc.res, got, tc.want)
		}
	}
	for _, res := range []Result{
		{Status: StatusSkipped, Err: context.Canceled},
		{Status: StatusError, RawValue: "无"},
		{Status: StatusError, RawValue: "原生"},
	} {
		settleUncertainReason(&res, false)
		if res.Reason != "" {
			t.Errorf("definite or skipped result acquired an uncertain reason: %+v", res)
		}
	}
	if got := (Result{Status: StatusError, Err: context.Canceled}).Outcome(); got != "skipped" {
		t.Errorf("canceled result outcome = %q, want skipped", got)
	}
}
