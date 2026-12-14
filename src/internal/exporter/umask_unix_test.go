//go:build unix

package exporter

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestCSVHonorsRestrictiveUmask(t *testing.T) {
	if path := os.Getenv("NODECHECKER_UMASK_TEST_PATH"); path != "" {
		syscall.Umask(0o777)
		if _, err := WriteCSVToPath(config.DefaultConfig(), nil, path); err != nil {
			t.Fatal(err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "private.csv")
	cmd := exec.Command(os.Args[0], "-test.run=^TestCSVHonorsRestrictiveUmask$")
	cmd.Env = append(os.Environ(), "NODECHECKER_UMASK_TEST_PATH="+path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v: %s", err, output)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0 {
		t.Fatalf("mode: %v, error: %v", info, err)
	}
}
