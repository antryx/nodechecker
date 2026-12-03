"""Instrument the unmodified checker request helper; no probe logic changed."""
from pathlib import Path
import shutil
import sys

root=Path(sys.argv[1])
checker=root/'internal/unlock/checker.go'
s=checker.read_text(encoding='utf8')
replacements=[
    ('\t"io"\n', '\t"io"\n\t"log"\n'),
    ('\t\tif r := recover(); r != nil {\n', '\t\tif r := recover(); r != nil {\n\t\t\tlog.Printf("[CHECK] node=%v platform=%s panic", ctx.Value(debugNodeKey{}), c.platform)\n'),
    ('\tresp, err := c.Do(req)\n\tif err != nil {\n\t\treturn nil, &httpError{err: err}\n\t}\n\tdefer resp.Body.Close()',
     '\tlog.Printf("[HTTP] node=%v method=%s host=%s", ctx.Value(debugNodeKey{}), req.Method, req.URL.Hostname())\n\tresp, err := c.Do(req)\n\tif err != nil {\n\t\tlog.Printf("[HTTP] node=%v host=%s request_error", ctx.Value(debugNodeKey{}), req.URL.Hostname())\n\t\treturn nil, &httpError{err: err}\n\t}\n\tlog.Printf("[HTTP] node=%v host=%s status=%d", ctx.Value(debugNodeKey{}), req.URL.Hostname(), resp.StatusCode)\n\tdefer resp.Body.Close()'),
]
for old,new in replacements:
    assert s.count(old)==1,old
    s=s.replace(old,new)
checker.write_text(s,encoding='utf8')
shutil.copy(Path(__file__).resolve().parent/'adapter.go',root/'internal/unlock/comparison_adapter.go')
(root/'comparison').mkdir()
shutil.copy(Path(__file__).resolve().parent/'main.go',root/'comparison/main.go')
