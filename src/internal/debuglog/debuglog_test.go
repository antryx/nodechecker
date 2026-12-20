package debuglog

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/redact"
)

func TestDisabledCreatesNoDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	s, err := Init(Options{Enabled: false, Dir: dir})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if s.Enabled() {
		t.Fatal("disabled sink should not be enabled")
	}
	if err := s.WriteNodeTrace(&NodeTrace{Index: 1, Name: "x"}); err != nil {
		t.Fatalf("disabled WriteNodeTrace should be a no-op, got %v", err)
	}
	if err := s.AppendFailed([]string{"a"}); err != nil {
		t.Fatalf("disabled AppendFailed should be a no-op, got %v", err)
	}
	s.WritePanic("boom") // 不应 panic、也不应创建文件
	if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
		t.Fatalf("disabled sink must not create %s", dir)
	}
}

func TestEnabledWritesArtifacts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	s, err := Init(Options{Enabled: true, Dir: dir, CapturePanic: true, MaxLogLines: 5})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !s.Enabled() {
		t.Fatal("sink should be enabled")
	}
	runDir := s.RunDir()
	if _, statErr := os.Stat(filepath.Join(runDir, "env.txt")); statErr != nil {
		t.Errorf("缺少文件 env.txt: %v", statErr)
	}

	// 节点链路（含内核日志裁剪）
	tr := &NodeTrace{
		Index:  7,
		Name:   "香港/华丽:名称*带|非法字符",
		Type:   "vless",
		Server: "1.2.3.4:443",
		Kernel: []string{"l1", "l2", "l3", "l4", "l5", "l6"},
		Stages: []Stage{{Name: "阶段1", Elapsed: 12.5, OK: true, Detail: "ok"}},
	}
	if err := s.WriteNodeTrace(tr); err != nil {
		t.Fatalf("WriteNodeTrace: %v", err)
	}
	traces, _ := filepath.Glob(filepath.Join(runDir, "node-traces", "*.json"))
	if len(traces) != 1 {
		t.Fatalf("expected 1 trace file, got %d", len(traces))
	}
	base := filepath.Base(traces[0])
	if strings.ContainsAny(base, `/\:*?"<>|`) {
		t.Errorf("文件名未清理非法字符: %s", base)
	}
	if !strings.HasPrefix(base, "007_") {
		t.Errorf("文件名应带三位序号前缀, got %s", base)
	}
	data, _ := os.ReadFile(traces[0])
	if strings.Count(string(data), `"l`) != 5 {
		t.Errorf("内核日志应按 MaxLogLines=5 裁剪，实际内容:\n%s", data)
	}

	if err := s.AppendFailed([]string{"#1 nodeA", "#2 nodeB"}); err != nil {
		t.Fatalf("AppendFailed: %v", err)
	}
	if err := s.AppendFailed([]string{"#3 nodeC"}); err != nil {
		t.Fatalf("AppendFailed 2: %v", err)
	}
	failed, _ := os.ReadFile(filepath.Join(runDir, "failed-nodes.log"))
	if got := strings.Count(string(failed), "\n"); got != 3 {
		t.Errorf("failed-nodes.log 应有 3 行, got %d:\n%s", got, failed)
	}

	if err := s.Close(Summary{Total: 3, Alive: 1, Dead: 2, Retried: 1, CSVPath: "result.csv"}); err != nil {
		t.Fatalf("Close: %v", err)
	}
	index, _ := os.ReadFile(filepath.Join(runDir, "README.md"))
	for _, want := range []string{"输入节点: 3", "可用节点: 1", "自动重测节点: 1"} {
		if !strings.Contains(string(index), want) {
			t.Errorf("README.md 缺少 %q:\n%s", want, index)
		}
	}
}

func TestWritePanicCreatesFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	s, err := Init(Options{Enabled: true, Dir: dir, CapturePanic: true, MaxLogLines: 10})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				s.WritePanic(r)
			}
		}()
		panic("模拟崩溃")
	}()
	data, err := os.ReadFile(filepath.Join(s.RunDir(), "panic.txt"))
	if err != nil {
		t.Fatalf("panic.txt 未生成: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "模拟崩溃") || !strings.Contains(content, "goroutine") {
		t.Errorf("panic.txt 内容不完整:\n%s", content)
	}
}

func TestInitMaxLogLinesDefault(t *testing.T) {
	s, err := Init(Options{Enabled: true, Dir: filepath.Join(t.TempDir(), "l"), MaxLogLines: 0})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if s.opts.MaxLogLines != 200 {
		t.Errorf("MaxLogLines 默认应为 200, got %d", s.opts.MaxLogLines)
	}
	_ = time.Now()
}

func TestDiagnosticRedactsURLs(t *testing.T) {
	sink, err := Init(Options{Enabled: true, Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	raw := "https://username:pass@example.com/short?secret=abc#fragment"
	if err = sink.WriteNodeTrace(&NodeTrace{Index: 1, Name: "node", Source: raw, Stages: []Stage{{Detail: "failed " + raw}}}); err != nil {
		t.Fatal(err)
	}
	if err = sink.AppendFailed([]string{"source=" + raw}); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(sink.RunDir(), "node-traces", "*.json"))
	files = append(files, filepath.Join(sink.RunDir(), "failed-nodes.log"))
	for _, p := range files {
		b, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		for _, secret := range []string{"username", "pass", "short", "abc", "fragment"} {
			if strings.Contains(string(b), secret) {
				t.Errorf("%s leaked %q: %s", p, secret, b)
			}
		}
	}
}
func TestWriteNodeTraceDoesNotMutateInput(t *testing.T) {
	s, e := Init(Options{Enabled: true, Dir: t.TempDir(), MaxLogLines: 1})
	if e != nil {
		t.Fatal(e)
	}
	tr := &NodeTrace{Index: 1, Name: "x", Kernel: []string{"first", "second"}}
	if e = s.WriteNodeTrace(tr); e != nil {
		t.Fatal(e)
	}
	if len(tr.Kernel) != 2 || tr.Kernel[0] != "first" {
		t.Fatal("original trace mutated")
	}
}

func TestRegisteredSecretsAreRedactedInDiagnostics(t *testing.T) {
	secret := "FAKEsecret928375"
	redact.SetSubscriptionSecrets([]string{"https://example.com/sub?token=" + secret})
	defer redact.SetSubscriptionSecrets(nil)
	sink, err := Init(Options{Enabled: true, Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err = sink.WriteNodeTrace(&NodeTrace{Index: 1, Name: "node " + secret, Stages: []Stage{{Detail: "bare " + secret}}, Unlock: []UnlockTraceLine{{Evidence: secret, RegionSource: secret}}, Kernel: []string{"credential " + secret}}); err != nil {
		t.Fatal(err)
	}
	if err = sink.AppendFailed([]string{"bare " + secret}); err != nil {
		t.Fatal(err)
	}
	paths, _ := filepath.Glob(filepath.Join(sink.RunDir(), "node-traces", "*.json"))
	paths = append(paths, filepath.Join(sink.RunDir(), "failed-nodes.log"))
	if len(paths) != 2 {
		t.Fatalf("unexpected paths %v", paths)
	}
	for _, path := range paths {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(path, secret) || strings.Contains(string(b), secret) {
			t.Fatal("diagnostic leaked registered test secret")
		}
	}
}

func TestSeparateSourceLogsAndCollisionSafety(t *testing.T) {
	root := t.TempDir()
	s, err := Init(Options{Enabled: true, Dir: root})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.AddSource("example.test", []int{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.AddSource("example.test", []int{3})
	if err != nil {
		t.Fatal(err)
	}
	// 目录按「来源桶/本次运行」两级；同桶同一分钟重跑必须换到 -2 目录而不是复用。
	if first.RunDir() == second.RunDir() {
		t.Fatalf("source run dirs must differ: %s", first.RunDir())
	}
	for _, dir := range []string{first.RunDir(), second.RunDir()} {
		if got := filepath.Base(filepath.Dir(dir)); got != "example.test" {
			t.Fatalf("source dir %s should live under example.test/ (got %s)", dir, got)
		}
	}
	if got := filepath.Base(filepath.Dir(s.RunDir())); got != GlobalBucket {
		t.Fatalf("global run dir %s should live under %s/ (got %s)", s.RunDir(), GlobalBucket, got)
	}
	for _, index := range []int{1, 2, 3} {
		if err := s.WriteNodeTrace(&NodeTrace{Index: index, Name: "node"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		sink *Sink
		want int
	}{{first, 2}, {second, 1}, {s, 0}} {
		paths, err := filepath.Glob(filepath.Join(tc.sink.RunDir(), "node-traces", "*.json"))
		if err != nil || len(paths) != tc.want {
			t.Fatalf("%s: traces=%d want=%d err=%v", tc.sink.RunDir(), len(paths), tc.want, err)
		}
	}
	if s.SourceForIndex(1) != first || s.SourceForIndex(3) != second || s.SourceForIndex(100) != s {
		t.Fatal("incorrect routing by node index")
	}
	if err := first.AppendFailed([]string{"first source"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(second.RunDir(), "failed-nodes.log")); !os.IsNotExist(err) {
		t.Fatalf("source failures mixed: %v", err)
	}
}

func TestConcurrentRunsDoNotReuseLogDirectory(t *testing.T) {
	root := t.TempDir()
	started := time.Date(2026, 11, 30, 22, 50, 29, 0, time.UTC)
	opts := Options{Enabled: true, Dir: root, Bucket: "example.test"}
	const n = 8
	startCh := make(chan struct{})
	dirs := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			s, err := initAt(opts, started)
			if err != nil {
				errs[idx] = err
				return
			}
			dirs[idx] = s.RunDir()
		}(i)
	}
	close(startCh)
	wg.Wait()
	seen := make(map[string]bool, n)
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("goroutine %d initAt failed: %v", i, errs[i])
		}
		if dirs[i] == "" || seen[dirs[i]] {
			t.Fatalf("duplicate or empty runDir: %v", dirs)
		}
		seen[dirs[i]] = true
	}
}

func TestWriteNodeTraceSanitizesControlChars(t *testing.T) {
	s, err := Init(Options{Enabled: true, Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteNodeTrace(&NodeTrace{Index: 1, Name: "bad\x00name\r\n\t"}); err != nil {
		t.Fatalf("WriteNodeTrace with control chars failed: %v", err)
	}
}

func TestInitFailsAndCleansUpOnACLError(t *testing.T) {
	prev := restrictDirACLFn
	t.Cleanup(func() { restrictDirACLFn = prev })
	restrictDirACLFn = func(string) error { return errors.New("acl denied") }

	// 新建根目录 ACL 失败：清理空根目录且不写入 env.txt
	newRoot := filepath.Join(t.TempDir(), "new-root")
	if _, err := Init(Options{Enabled: true, Dir: newRoot}); err == nil {
		t.Fatal("expected Init to fail when new root ACL fails")
	}
	if _, err := os.Stat(newRoot); !os.IsNotExist(err) {
		t.Fatalf("new root dir should be removed after ACL failure, stat err=%v", err)
	}

	// 既有根目录下的 runDir ACL 失败：保留既有根目录，但清理 runDir 且不写入 env.txt
	existingRoot := filepath.Join(t.TempDir(), "existing-root")
	if err := os.MkdirAll(existingRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(Options{Enabled: true, Dir: existingRoot}); err == nil {
		t.Fatal("expected Init to fail when runDir ACL fails")
	}
	entries, err := os.ReadDir(existingRoot)
	if err != nil {
		t.Fatalf("existing root dir must remain intact: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no leaked runDir or env.txt, got %v", entries)
	}
}

func TestWriteNodePanicDoesNotConsumeMainPanicFile(t *testing.T) {
	s, err := Init(Options{Enabled: true, Dir: t.TempDir(), CapturePanic: true})
	if err != nil {
		t.Fatal(err)
	}
	s.WriteNodePanic(1, "node-a", "recovered-node-panic")
	if _, err := os.Stat(filepath.Join(s.RunDir(), "panic.txt")); !os.IsNotExist(err) {
		t.Fatalf("node panic must not create panic.txt, err=%v", err)
	}
	nodeData, err := os.ReadFile(filepath.Join(s.RunDir(), "node-panics.log"))
	if err != nil || !strings.Contains(string(nodeData), "recovered-node-panic") {
		t.Fatalf("node-panics.log missing recovered panic: err=%v body=%q", err, nodeData)
	}
	s.WritePanic("fatal-main-panic")
	mainData, err := os.ReadFile(filepath.Join(s.RunDir(), "panic.txt"))
	if err != nil || !strings.Contains(string(mainData), "fatal-main-panic") || strings.Contains(string(mainData), "recovered-node-panic") {
		t.Fatalf("panic.txt should contain fatal main panic only: err=%v body=%q", err, mainData)
	}
}

func TestRecordTraceFailureRedactsError(t *testing.T) {
	secret := "FAKEtraceErr987654"
	redact.SetSubscriptionSecrets([]string{"https://example.com/sub?token=" + secret})
	defer redact.SetSubscriptionSecrets(nil)
	s, err := Init(Options{Enabled: true, Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	s.RecordTraceFailure(1, "node-"+secret, errors.New("open /tmp/"+secret+".json: denied"))
	_, errs := s.TraceStats()
	if len(errs) != 1 || strings.Contains(errs[0], secret) {
		t.Fatalf("trace failure leaked secret: %v", errs)
	}
}

func TestCloseDoesNotPromiseMissingEnvTxt(t *testing.T) {
	s, err := Init(Options{Enabled: true, Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	s.envOK = false
	if err := s.Close(Summary{}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(s.RunDir(), "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "运行环境（版本") || !strings.Contains(string(data), "本次写入失败") {
		t.Fatalf("README.md promised missing env.txt:\n%s", data)
	}
}

func TestTrimKernelLogsGroupsAttemptsWithoutOrphans(t *testing.T) {
	lines := []string{"--- 第 1 次尝试 ---", "a1-ev", "--- 第 2 次尝试 ---", "a2-ev"}
	if got := trimKernelLogs(lines, 3); !reflect.DeepEqual(got, []string{"--- 第 2 次尝试 ---", "a2-ev"}) {
		t.Fatalf("max=3 got %v", got)
	}
	single := []string{"--- 第 1 次尝试 ---", "real-event"}
	if got := trimKernelLogs(single, 1); !reflect.DeepEqual(got, []string{"real-event"}) {
		t.Fatalf("max=1 got %v", got)
	}
	longOne := []string{"--- 第 1 次尝试 ---", "e1", "e2", "e3"}
	if got := trimKernelLogs(longOne, 3); !reflect.DeepEqual(got, []string{"--- 第 1 次尝试 ---", "e2", "e3"}) {
		t.Fatalf("long single attempt max=3 got %v", got)
	}
}
