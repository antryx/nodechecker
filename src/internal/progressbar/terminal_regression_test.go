//go:build !windows

package progressbar

import (
	"os"
	"testing"
)

func TestNullDeviceIsNotTerminal(t *testing.T) {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("cannot open null device: %v", err)
	}
	defer f.Close()
	if isTerminal(f) {
		t.Fatal("null device is not an interactive terminal")
	}
}
