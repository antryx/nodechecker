package validate

import (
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
		invalid := false
		for _, issue := range res.Issues {
			if issue.Field == "output.csv_file" && issue.Level == LevelError {
				invalid = true
			}
		}
		if invalid != tc.invalid {
			t.Errorf("%q invalid=%v, want %v; issues=%+v", tc.path, invalid, tc.invalid, res.Issues)
		}
	}
}
