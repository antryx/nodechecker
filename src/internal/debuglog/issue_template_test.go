package debuglog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 随日志落盘的 ISSUE_TEMPLATE.md 与 GitHub 的 .github/ISSUE_TEMPLATE/bug_report.md 必须是同一份正文：
// 唯一真源是 GitHub 模板，本包只去掉其 YAML front matter 后原样嵌入。修改任一处后请同步另一处。
func TestIssueTemplateMatchesGitHubTemplate(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "ISSUE_TEMPLATE", "bug_report.md")) // 仓库根目录
	if err != nil {
		t.Fatalf("读取 GitHub 问题模板失败: %v", err)
	}
	body := strings.TrimSpace(stripFrontMatter(string(raw)))
	embedded := strings.TrimSpace(issueTemplate)
	if body != embedded {
		t.Fatal("internal/debuglog/ISSUE_TEMPLATE.md 与 .github/ISSUE_TEMPLATE/bug_report.md 正文不一致：\n" +
			"请把 GitHub 模板去掉开头 front matter（--- … ---）后的正文原样复制到 ISSUE_TEMPLATE.md")
	}
	for _, must := range []string{"-validate", "config.yaml", "crash-logs"} {
		if !strings.Contains(embedded, must) {
			t.Errorf("问题模板缺少关键提示 %q", must)
		}
	}
}

// stripFrontMatter 去掉 Markdown 开头的 YAML front matter 块（第一行 "---" 到下一个独占一行的 "---"）。
func stripFrontMatter(s string) string {
	s = strings.TrimPrefix(s, "\ufeff")
	if !strings.HasPrefix(s, "---") {
		return s
	}
	nl := strings.IndexByte(s, '\n')
	if nl < 0 {
		return s
	}
	rest := s[nl+1:]
	end := strings.Index(rest, "\n---")
	if end < 0 {
		return s
	}
	after := rest[end+1:] // 以闭合的 "---" 开头
	if i := strings.IndexByte(after, '\n'); i >= 0 {
		after = after[i+1:]
	} else {
		after = ""
	}
	return strings.TrimPrefix(after, "\n")
}
