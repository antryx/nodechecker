//go:build windows

package debuglog

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsRestrictDirACL(t *testing.T) {
	rootDir := filepath.Join(t.TempDir(), "crash-logs")
	s, err := Init(Options{
		Enabled:          true,
		Dir:              rootDir,
		CapturePanic:     true,
		CaptureNodeError: true,
		MaxLogLines:      10,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.WriteNodeTrace(&NodeTrace{
		Index:  1,
		Name:   "n1",
		Type:   "ss",
		Server: "example.com:443",
		Kernel: []string{"line1"},
	}); err != nil {
		t.Fatalf("WriteNodeTrace: %v", err)
	}

	// 新建的日志根目录与本次运行目录均应断开父级继承，不包含 Users / Everyone。
	for _, dir := range []string{rootDir, s.RunDir()} {
		out := runICACLS(t, dir)
		if hasInheritedDACL(out) {
			t.Errorf("%s should not inherit parent DACL ACEs:\n%s", dir, out)
		}
		if strings.Contains(strings.ToUpper(out), `BUILTIN\USERS`) {
			t.Errorf("%s should not grant BUILTIN\\Users:\n%s", dir, out)
		}
		if strings.Contains(strings.ToUpper(out), "EVERYONE:") {
			t.Errorf("%s should not include Everyone ACE:\n%s", dir, out)
		}
		if !strings.Contains(strings.ToUpper(out), `NT AUTHORITY\SYSTEM`) {
			t.Errorf("%s missing NT AUTHORITY\\SYSTEM ACE:\n%s", dir, out)
		}
		if !strings.Contains(strings.ToUpper(out), `BUILTIN\ADMINISTRATORS`) {
			t.Errorf("%s missing BUILTIN\\Administrators ACE:\n%s", dir, out)
		}
	}

	// 子目录中的文件自动继承受保护 ACL，不含 Users / Everyone。
	traceEntries, err := os.ReadDir(filepath.Join(s.RunDir(), "node-traces"))
	if err != nil || len(traceEntries) == 0 {
		t.Fatalf("read node-traces: %v (len=%d)", err, len(traceEntries))
	}
	tracePath := filepath.Join(s.RunDir(), "node-traces", traceEntries[0].Name())
	traceOut := runICACLS(t, tracePath)
	if strings.Contains(strings.ToUpper(traceOut), `BUILTIN\USERS`) {
		t.Errorf("%s should not grant BUILTIN\\Users:\n%s", tracePath, traceOut)
	}
	if strings.Contains(strings.ToUpper(traceOut), "EVERYONE:") {
		t.Errorf("%s should not include Everyone ACE:\n%s", tracePath, traceOut)
	}
	if !strings.Contains(strings.ToUpper(traceOut), `NT AUTHORITY\SYSTEM`) {
		t.Errorf("%s missing NT AUTHORITY\\SYSTEM ACE:\n%s", tracePath, traceOut)
	}
}

func TestWindowsExistingRootDirACLPreserved(t *testing.T) {
	existingDir := filepath.Join(t.TempDir(), "shared-dir")
	if err := os.MkdirAll(existingDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	before := runICACLS(t, existingDir)

	s, err := Init(Options{Enabled: true, Dir: existingDir})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	after := runICACLS(t, existingDir)
	if before != after {
		t.Errorf("pre-existing root dir ACL changed:\nbefore:\n%s\nafter:\n%s", before, after)
	}

	runOut := runICACLS(t, s.RunDir())
	if hasInheritedDACL(runOut) {
		t.Errorf("new runDir %s should not inherit parent DACL ACEs:\n%s", s.RunDir(), runOut)
	}
	if strings.Contains(strings.ToUpper(runOut), `BUILTIN\USERS`) {
		t.Errorf("new runDir %s should not grant BUILTIN\\Users:\n%s", s.RunDir(), runOut)
	}
}

func hasInheritedDACL(icaclsOut string) bool {
	for _, line := range strings.Split(icaclsOut, "\n") {
		if strings.Contains(strings.ToUpper(line), `MANDATORY LABEL\`) {
			continue
		}
		if strings.Contains(line, "(I)") {
			return true
		}
	}
	return false
}

func runICACLS(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("icacls", path).CombinedOutput()
	if err != nil {
		t.Fatalf("icacls %s failed: %v\n%s", path, err, string(out))
	}
	return string(out)
}
