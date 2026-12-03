"""Wrap existing transport for safe HTTP debugging; leave checker logic unchanged."""
from pathlib import Path
import shutil,sys
root=Path(sys.argv[1]);here=Path(__file__).resolve().parent
p=root/'checkers/common.go';s=p.read_text()
s=s.replace('\t"io"\n','\t"io"\n\t"log"\n',1)
needle='\t\tTransport: transport,\n';assert s.count(needle)==1
s=s.replace(needle,'\t\tTransport: comparisonDebugTransport{transport},\n')
insert='''
// Comparison-only debug wrapper, records no headers, paths, body or tokens.
type comparisonDebugTransport struct{ base http.RoundTripper }
func (t comparisonDebugTransport) RoundTrip(req *http.Request) (*http.Response,error) {
    resp,err:=t.base.RoundTrip(req)
    if err!=nil {log.Printf("HTTP method=%s host=%s result=error",req.Method,req.URL.Hostname());return resp,err}
    log.Printf("HTTP method=%s host=%s status=%d",req.Method,req.URL.Hostname(),resp.StatusCode)
    return resp,nil
}
'''
s += '\n'+insert;p.write_text(s)
(root/'comparison').mkdir();shutil.copy(here/'main.go',root/'comparison/main.go')
