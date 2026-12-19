package unlock

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// TestSettleUncertainReason 锁住两条调用路径共用的归并规则：
// 只有「非解锁/锁定/跳过且没有有效原始值」的结果才会被补 Reason，
// 时间窗耗尽的兜底优先于 normalizeUncertainReason。
func TestSettleUncertainReason(t *testing.T) {
	cases := []struct {
		name       string
		res        Result
		expired    bool
		wantReason string
	}{
		{
			name:       "expired_request_error_becomes_timeout",
			res:        Result{Reason: "request_error"},
			expired:    true,
			wantReason: "timeout",
		},
		{
			name:       "expired_empty_reason_becomes_timeout",
			res:        Result{},
			expired:    true,
			wantReason: "timeout",
		},
		{
			name:       "not_expired_keeps_specific_reason",
			res:        Result{Reason: "challenge"},
			wantReason: "challenge",
		},
		{
			name:       "empty_reason_falls_back_to_normalizer",
			res:        Result{Err: fmt.Errorf("x: %w", context.DeadlineExceeded)},
			wantReason: "timeout",
		},
		{
			name:       "unlocked_result_untouched",
			res:        Result{Status: StatusUnlocked},
			expired:    true,
			wantReason: "",
		},
		{
			name:       "locked_result_untouched",
			res:        Result{Status: StatusLocked},
			expired:    true,
			wantReason: "",
		},
		{
			name:       "skipped_result_untouched",
			res:        Result{Status: StatusSkipped, Err: context.Canceled},
			expired:    true,
			wantReason: "",
		},
		{
			name:       "valid_raw_value_untouched",
			res:        Result{Reason: "", RawValue: "12%"},
			expired:    true,
			wantReason: "",
		},
		{
			name:       "expired_but_specific_reason_kept",
			res:        Result{Reason: "insufficient_evidence"},
			expired:    true,
			wantReason: "insufficient_evidence",
		},
		{
			name:       "reset_error_normalized",
			res:        Result{Err: errors.New("read: connection reset by peer")},
			wantReason: "request_error",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settleUncertainReason(&tc.res, tc.expired)
			if tc.res.Reason != tc.wantReason {
				t.Fatalf("Reason=%q want %q", tc.res.Reason, tc.wantReason)
			}
		})
	}
}
