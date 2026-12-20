package debuglog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP3EnvTxtIncludesVersionAndRedactionReason(t *testing.T) {
	base := filepath.Join(t.TempDir(), "logs")
	s, err := Init(Options{
		Enabled: true,
		Dir:     base,
		Version: "v1.15.1 (test)",
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(s.RunDir(), "env.txt"))
	if err != nil {
		t.Fatalf("read env.txt: %v", err)
	}
	env := string(data)
	for _, want := range []string{
		"- 程序版本: v1.15.1 (test)",
		"- 工作目录: [已隐藏（保护隐私）]",
		"- 命令行: [已隐藏（防泄露订阅与凭据）]",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("env.txt missing %q:\n%s", want, env)
		}
	}
	if err := s.Close(Summary{}); err != nil {
		t.Fatalf("Close: %v", err)
	}
	idx, err := os.ReadFile(filepath.Join(s.RunDir(), "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	if !strings.Contains(string(idx), "工作目录与命令行默认隐藏") {
		t.Errorf("README.md env.txt description not updated:\n%s", string(idx))
	}
}
