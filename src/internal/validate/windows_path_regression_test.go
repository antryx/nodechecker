package validate

import (
	"runtime"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestWindowsCSVPathValidation(t *testing.T) {
	for _, tc := range []struct {
		path    string
		invalid bool
	}{
		{`C:\results\{source}_{time}.csv`, false},
		{`\\server\share\{source}.csv`, false},
		{`output/{source}:bad.csv`, true},
		{`C:\results\bad:name.csv`, true},
		{"output/bad\x00name.csv", true},
	} {
		cfg := config.DefaultConfig()
		cfg.Output.CSVFile = tc.path
		res := &Result{}
		checkOutput(res, cfg)
		found := false
		want := LevelError
		if runtime.GOOS != "windows" && !strings.ContainsRune(tc.path, 0) {
			want = LevelWarn
		}
		for _, issue := range res.Issues {
			if issue.Field == "output.csv_file" && issue.Level == want && strings.Contains(issue.Problem, "Windows 非法字符") {
				found = true
			}
		}
		if found != tc.invalid {
			t.Errorf("%q issue=%v, want %v; issues=%+v", tc.path, found, tc.invalid, res.Issues)
		}
	}
}
