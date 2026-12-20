package debuglog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestrictedDirSDDL(t *testing.T) {
	tests := []struct {
		name    string
		sid     string
		want    string
		wantErr bool
	}{
		{
			name: "regular user SID",
			sid:  "S-1-5-21-1000-2000-3000-1001",
			want: "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-1000-2000-3000-1001)",
		},
		{
			name: "SYSTEM SID deduplicated",
			sid:  "S-1-5-18",
			want: "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
		},
		{
			name: "Administrators SID deduplicated",
			sid:  "S-1-5-32-544",
			want: "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
		},
		{
			name:    "empty SID rejected",
			sid:     "",
			wantErr: true,
		},
		{
			name:    "malformed injection SID rejected",
			sid:     "S-1-5-21)(A;;FA;;;WD",
			wantErr: true,
		},
		{
			name:    "truncated SID rejected",
			sid:     "S-1",
			wantErr: true,
		},
		{
			name:    "trailing hyphen rejected",
			sid:     "S-1-5-",
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := restrictedDirSDDL(tc.sid)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.sid, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.sid, err)
			}
			if got != tc.want {
				t.Fatalf("restrictedDirSDDL(%q) = %q, want %q", tc.sid, got, tc.want)
			}
		})
	}
}

func TestReadmeCSVLabelMatchesPathKind(t *testing.T) {
	t.Run("single csv file", func(t *testing.T) {
		s, err := Init(Options{Enabled: true, Dir: filepath.Join(t.TempDir(), "logs")})
		if err != nil {
			t.Fatalf("Init: %v", err)
		}
		if err := s.Close(Summary{CSVPath: filepath.Join("output", "result.CSV")}); err != nil {
			t.Fatalf("Close: %v", err)
		}
		idx, err := os.ReadFile(filepath.Join(s.RunDir(), "README.md"))
		if err != nil {
			t.Fatalf("read README.md: %v", err)
		}
		if !strings.Contains(string(idx), "- CSV 文件: ") {
			t.Errorf("expected CSV 文件 label, got:\n%s", string(idx))
		}
	})

	t.Run("output directory", func(t *testing.T) {
		s, err := Init(Options{Enabled: true, Dir: filepath.Join(t.TempDir(), "logs")})
		if err != nil {
			t.Fatalf("Init: %v", err)
		}
		if err := s.Close(Summary{CSVPath: "output"}); err != nil {
			t.Fatalf("Close: %v", err)
		}
		idx, err := os.ReadFile(filepath.Join(s.RunDir(), "README.md"))
		if err != nil {
			t.Fatalf("read README.md: %v", err)
		}
		if !strings.Contains(string(idx), "- CSV 目录: output") {
			t.Errorf("expected CSV 目录 label, got:\n%s", string(idx))
		}
	})
}
