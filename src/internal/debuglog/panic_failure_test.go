package debuglog

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWritePanicReportsWriteFailure(t *testing.T) {
	sink, err := Init(Options{Enabled: true, Dir: t.TempDir(), CapturePanic: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(sink.RunDir(), "panic.txt"), 0o700); err != nil {
		t.Fatal(err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stderr
	os.Stderr = writer
	defer func() { os.Stderr = original }()
	sink.WritePanic("example")
	writer.Close()
	output, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "写入崩溃日志失败") {
		t.Fatalf("missing failure diagnostic: %q", output)
	}
}
