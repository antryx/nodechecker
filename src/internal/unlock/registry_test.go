package unlock

import "testing"

func TestErrorCellIsNotLocked(t *testing.T) {
	if got := (Result{Status: StatusError}).FormatCell("√", "×"); got != "-" {
		t.Fatalf("got %q", got)
	}
	if got := (Result{Status: StatusLocked}).FormatCell("√", "×"); got != "×" {
		t.Fatalf("got %q", got)
	}
}
