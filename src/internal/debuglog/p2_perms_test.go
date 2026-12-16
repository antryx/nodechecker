package debuglog

import (
	"io/fs"
	"path/filepath"
	"runtime"
	"testing"
)

func TestP2DebugLogRestrictivePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}
	base := filepath.Join(t.TempDir(), "crash-logs")
	s, err := Init(Options{
		Enabled:          true,
		Dir:              base,
		CapturePanic:     true,
		CaptureNodeError: true,
		MaxLogLines:      10,
	})
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if err := s.WriteNodeTrace(&NodeTrace{
		Index:  1,
		Name:   "n1",
		Type:   "ss",
		Server: "example.com:443",
		Kernel: []string{"line1"},
	}); err != nil {
		t.Fatalf("WriteNodeTrace failed: %v", err)
	}
	if err := s.AppendFailed([]string{"n1"}); err != nil {
		t.Fatalf("AppendFailed failed: %v", err)
	}
	if err := s.Close(Summary{}); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if err := filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has overly permissive mode %04o (want no group/other bits)", path, info.Mode().Perm())
		}
		return nil
	}); err != nil {
		t.Fatalf("WalkDir failed: %v", err)
	}
}
