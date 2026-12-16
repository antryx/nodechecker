package unlock

import (
	"strings"
	"testing"
)

func TestP3GeminiBlockedEvidenceOnlyMentionsChinaForCHN(t *testing.T) {
	chn := geminiBlockedEvidence("Gemini 政策地区在受限名单且独立地区信号印证", "CHN")
	if !strings.Contains(chn, "中国大陆") {
		t.Fatalf("expected CHN evidence to mention 中国大陆, got %q", chn)
	}
	irn := geminiBlockedEvidence("Gemini 政策地区在受限名单且独立地区信号印证", "IRN")
	if strings.Contains(irn, "中国大陆") || !strings.Contains(irn, "IRN") {
		t.Fatalf("unexpected IRN evidence: %q", irn)
	}
}
