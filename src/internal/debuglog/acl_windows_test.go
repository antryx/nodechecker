//go:build windows

package debuglog

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

var (
	procGetNamedSecurityInfoW                          = advapi32.NewProc("GetNamedSecurityInfoW")
	procConvertSecurityDescriptorToStringSecurityDescW = advapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
)

func TestWindowsRestrictDirACL(t *testing.T) {
	rootDir := filepath.Join(t.TempDir(), "crash-logs")
	s, err := Init(Options{
		Enabled:      true,
		Dir:          rootDir,
		CapturePanic: true,
		MaxLogLines:  10,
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

	// 按 SDDL SID 与标志校验，避免非英文 Windows 下 icacls 显示名本地化导致误判。
	for _, dir := range []string{rootDir, s.RunDir()} {
		sddl := readDirDACLSDDL(t, dir)
		protected, inherited, trustees := parseDACLSDDL(t, sddl)
		if !protected || inherited {
			t.Errorf("%s expected protected non-inherited DACL, got %q", dir, sddl)
		}
		if trustees["BU"] {
			t.Errorf("%s should not grant BUILTIN\\Users (BU): %q", dir, sddl)
		}
		if trustees["WD"] {
			t.Errorf("%s should not grant Everyone (WD): %q", dir, sddl)
		}
		if !trustees["SY"] {
			t.Errorf("%s missing SYSTEM (SY) ACE: %q", dir, sddl)
		}
		if !trustees["BA"] {
			t.Errorf("%s missing Administrators (BA) ACE: %q", dir, sddl)
		}
	}

	// 子目录中的文件自动继承受保护目录的 ACL，不含 BU / WD。
	traceEntries, err := os.ReadDir(filepath.Join(s.RunDir(), "node-traces"))
	if err != nil || len(traceEntries) == 0 {
		t.Fatalf("read node-traces: %v (len=%d)", err, len(traceEntries))
	}
	tracePath := filepath.Join(s.RunDir(), "node-traces", traceEntries[0].Name())
	traceSDDL := readDirDACLSDDL(t, tracePath)
	_, _, traceTrustees := parseDACLSDDL(t, traceSDDL)
	if traceTrustees["BU"] {
		t.Errorf("%s should not grant BUILTIN\\Users (BU): %q", tracePath, traceSDDL)
	}
	if traceTrustees["WD"] {
		t.Errorf("%s should not grant Everyone (WD): %q", tracePath, traceSDDL)
	}
	if !traceTrustees["SY"] || !traceTrustees["BA"] {
		t.Errorf("%s missing SY/BA ACE: %q", tracePath, traceSDDL)
	}
}

func TestWindowsExistingRootDirACLPreserved(t *testing.T) {
	existingDir := filepath.Join(t.TempDir(), "shared-dir")
	if err := os.MkdirAll(existingDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	before := readDirDACLSDDL(t, existingDir)

	s, err := Init(Options{Enabled: true, Dir: existingDir})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	after := readDirDACLSDDL(t, existingDir)
	if before != after {
		t.Errorf("pre-existing root dir ACL changed:\nbefore: %s\nafter:  %s", before, after)
	}

	runSDDL := readDirDACLSDDL(t, s.RunDir())
	protected, inherited, trustees := parseDACLSDDL(t, runSDDL)
	if !protected || inherited {
		t.Errorf("new runDir %s expected protected non-inherited DACL, got %q", s.RunDir(), runSDDL)
	}
	if trustees["BU"] || trustees["WD"] {
		t.Errorf("new runDir %s should not grant BU/WD: %q", s.RunDir(), runSDDL)
	}
}

func parseDACLSDDL(t *testing.T, sddl string) (protected, hasInheritedACE bool, trustees map[string]bool) {
	t.Helper()
	trustees = make(map[string]bool)
	rest, ok := strings.CutPrefix(sddl, "D:")
	if !ok {
		t.Fatalf("unexpected DACL SDDL without D: prefix: %q", sddl)
	}
	flagEnd := strings.IndexByte(rest, '(')
	if flagEnd < 0 {
		flagEnd = len(rest)
	}
	protected = strings.Contains(rest[:flagEnd], "P")
	aces := rest[flagEnd:]
	for len(aces) > 0 {
		open := strings.IndexByte(aces, '(')
		if open < 0 {
			break
		}
		closeIdx := strings.IndexByte(aces[open:], ')')
		if closeIdx < 0 {
			t.Fatalf("malformed ACE in SDDL: %q", sddl)
		}
		fields := strings.Split(aces[open+1:open+closeIdx], ";")
		if len(fields) >= 6 {
			if strings.Contains(fields[1], "ID") {
				hasInheritedACE = true
			}
			trustees[strings.ToUpper(fields[5])] = true
		}
		aces = aces[open+closeIdx+1:]
	}
	return protected, hasInheritedACE, trustees
}

func readDirDACLSDDL(t *testing.T, path string) string {
	t.Helper()
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(%s): %v", path, err)
	}
	var sd uintptr
	r1, _, _ := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInformation,
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&sd)),
	)
	if r1 != 0 {
		t.Fatalf("GetNamedSecurityInfoW(%s) failed: %v", path, syscall.Errno(r1))
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var sddlPtr *uint16
	var sddlLen uint32
	r1, _, callErr := procConvertSecurityDescriptorToStringSecurityDescW.Call(
		sd,
		sddlRevision1,
		daclSecurityInformation,
		uintptr(unsafe.Pointer(&sddlPtr)),
		uintptr(unsafe.Pointer(&sddlLen)),
	)
	if r1 == 0 {
		t.Fatalf("ConvertSecurityDescriptorToStringSecurityDescriptorW(%s) failed: %v", path, callErr)
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(sddlPtr))))
	return syscall.UTF16ToString(unsafe.Slice(sddlPtr, sddlLen))
}
