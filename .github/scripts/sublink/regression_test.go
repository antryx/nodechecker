package unlock

import (
    "testing"
    "sublink/models"
)
// These tests document observed behavior; they do not endorse the verdicts.
func TestComparisonBoundaryBehavior(t *testing.T) {
 t.Run("claude_403_same_url",func(t *testing.T){
  r:=evaluateClaudeUnlockProbe(UnlockRuntime{},&unlockHTTPResponse{StatusCode:403,FinalURL:"https://claude.ai/",Body:"access denied"})
  if r.Status!=models.UnlockStatusAvailable {t.Fatalf("observed %q",r.Status)}
 })
 t.Run("openai_500_error_pages",func(t *testing.T){
  r:=evaluateOpenAIUnlockProbe(UnlockRuntime{},&unlockHTTPResponse{StatusCode:500,Body:"server error"},&unlockHTTPResponse{StatusCode:500,Body:"server error"})
  if r.Status!=models.UnlockStatusAvailable {t.Fatalf("observed %q",r.Status)}
 })
 t.Run("gemini_missing_marker",func(t *testing.T){
  r:=evaluateGeminiUnlockProbe(UnlockRuntime{},&unlockHTTPResponse{StatusCode:200,Body:"generic challenge page"})
  if r.Status!=models.UnlockStatusRestricted {t.Fatalf("observed %q",r.Status)}
 })
 t.Run("netflix_two_missing_titles",func(t *testing.T){
  r:=evaluateNetflixUnlockProbe(&unlockHTTPResponse{StatusCode:200,Body:"oh no!"},&unlockHTTPResponse{StatusCode:200,Body:"oh no!"})
  if r.Status!=models.UnlockStatusPartial {t.Fatalf("observed %q",r.Status)}
 })
}
