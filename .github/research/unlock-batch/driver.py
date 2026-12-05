#!/usr/bin/env python3
"""批量实测：用两条公开订阅逐节点跑媒体/AI解锁检测（不跑带宽/延迟报告）。

由 unlock-batch-research.yml 调用。所有结果写到 --results 目录（脱敏后
可作为 Actions artifact 上传）；含凭据的转换配置只写到 --work 目录，
绝不写进 results。

用法见 workflow 文件。每个项目独立 try/except，一个项目失败不影响其余。
"""
import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

SUBS = [
    ("v2rayfree", "https://raw.githubusercontent.com/free-nodes/v2rayfree/refs/heads/main/sub"),
    ("shaoyouvip", "https://raw.githubusercontent.com/shaoyouvip/free/refs/heads/main/all.yaml"),
]

# key -> (repo, subdir-or-empty)
REPOS = {
    "xykt-rrc": ("xykt/RegionRestrictionCheck", ""),
    "onestream-rrc": ("1-stream/RegionRestrictionCheck", ""),
    "xykt-ipquality": ("xykt/IPQuality", ""),
    "ip-quality-check-1837620622": ("1837620622/ip-quality-check", ""),
    "anixops": ("AnixOps/AnixOps-speedtest", ""),
    "bestsub": ("bestruirui/BestSub", ""),
    "openai-checker": ("liandu2024/OpenAI-Checker", ""),
    "singbox-speedtest": ("liangxiao1714/singbox-speedtest", ""),
    "mmwx-speedtest": ("mmwx-group/mmwX-plugins", "speedtest"),
    "nodepilot": ("moshuiNW/clash-nodepilot", ""),
    "liquid-prism": ("mslxi/Liquid-Glass-Prism-dns", ""),
    "nkeonkeo-mut": ("nkeonkeo/MediaUnlockTest", ""),
    "oneclickvirt-ut": ("oneclickvirt/UnlockTests", ""),
    "shenguanqing": ("shenguanqing/unlock-checker", ""),
    "proxychecker": ("sinoser/ProxyChecker", ""),
    "subscheckpro": ("sinspired/subs-check-pro", ""),
    "netflix-verify": ("sjlleo/netflix-verify", ""),
    "yt1988-unlock-check": ("yt1988/unlock-check", ""),
    "proxysprint": ("yyyzl/ProxySprint", ""),
    "vpncheck": ("zeroner37/VPNCheck", ""),
}

MEDIA_PLATFORMS = [
    "chatgpt_web", "chatgpt_android", "chatgpt_ios", "gemini", "claude",
    "youtube", "tiktok", "netflix", "bilibili_cn", "bilibili_hkmctw",
    "bilibili_tw", "spotify", "disney", "bahamut",
]

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def clean(text, limit=200_000):
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    text = ANSI_RE.sub("", text)
    text = IP_RE.sub("[ip]", text)
    if len(text) > limit:
        text = text[:limit] + "\n...[truncated]\n" + text[-20_000:]
    return text


def run_cmd(args, timeout=120, cwd=None, env=None, log=None):
    """Run a command, return (returncode, output). Timeout kills process group."""
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    try:
        proc = subprocess.Popen(
            args, cwd=cwd, env=full_env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except Exception as e:  # noqa: BLE001
        return -1, f"spawn failed: {e}"
    try:
        out, _ = proc.communicate(timeout=timeout)
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            pass
        out, _ = proc.communicate()
        rc = -9
    text = out.decode("utf-8", "replace") if out else ""
    if log:
        Path(log).parent.mkdir(parents=True, exist_ok=True)
        Path(log).write_text(clean(text), encoding="utf-8")
    return rc, text


def write_result(results_dir, project, filename, text):
    p = Path(results_dir) / project / filename
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(clean(text), encoding="utf-8")
    return p


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class MihomoNode:
    """把单节点 YAML 以指定本地端口跑起来，用完杀掉。"""

    def __init__(self, mihomo_bin, work_dir):
        self.bin = mihomo_bin
        self.work = Path(work_dir)
        self.proc = None
        self.port = None
        self.logf = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()
        return False

    def start(self, node_yaml, timeout=20):
        if yaml is None:
            raise RuntimeError("pyyaml missing")
        cfg = yaml.safe_load(Path(node_yaml).read_text(encoding="utf-8"))
        self.port = free_port()
        cfg["mixed-port"] = self.port
        cfg.pop("external-controller", None)
        tmpdir = self.work / "mihomo-run"
        tmpdir.mkdir(parents=True, exist_ok=True)
        cfgpath = tmpdir / f"node-{self.port}.yaml"
        cfgpath.write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
        logpath = tmpdir / f"node-{self.port}.log"
        self.logf = open(logpath, "wb")
        self.proc = subprocess.Popen(
            [self.bin, "-f", str(cfgpath)],
            stdout=self.logf, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"mihomo exited rc={self.proc.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=1):
                    return self.port
            except OSError:
                time.sleep(0.3)
        raise RuntimeError("mihomo port not listening in time")

    def stop(self):
        if self.proc is not None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                    self.proc.wait(timeout=5)
            except Exception:
                pass
            self.proc = None
        if self.logf:
            try:
                self.logf.close()
            except Exception:
                pass
            self.logf = None


class Driver:
    def __init__(self, args):
        self.args = args
        self.work = Path(args.work).resolve()
        self.results = Path(args.results).resolve()
        self.upstream = self.work / "upstream"
        self.converted = self.work / "converted"
        self.summary = {}
        self.only = None
        if args.only.strip():
            self.only = {s.strip() for s in args.only.split(",") if s.strip()}
        self.nodechecker = os.environ.get("NODECHECKER_BIN", "node-checker")
        self.subconvert = os.environ.get("SUBCONVERT_BIN", "subconvert")
        self.mihomo = os.environ.get("MIHOMO_BIN", "mihomo")
        self.index = {}          # alias -> converter index dict
        self.baseline_rows = {}  # alias -> list of dict rows (CSV order)
        self.sample = {}         # alias -> list of seq (1-based)
        self.sample_small = {}
        self.sample_openai = {}

    def enabled(self, key):
        return self.only is None or key in self.only

    def record(self, key, status, detail="", seconds=None):
        self.summary[key] = {"status": status, "detail": detail[:2000]}
        if seconds is not None:
            self.summary[key]["seconds"] = round(seconds, 1)
        self.flush_summary()
        print(f"[{key}] {status} {detail[:160]}", flush=True)

    def flush_summary(self):
        self.results.mkdir(parents=True, exist_ok=True)
        (self.results / "summary.json").write_text(
            json.dumps(self.summary, ensure_ascii=False, indent=2), encoding="utf-8")

    # ---------- inventory ----------
    def clone_all(self):
        self.upstream.mkdir(parents=True, exist_ok=True)
        inv = {}
        for key, (repo, subdir) in REPOS.items():
            dest = self.upstream / key
            if not (dest / ".git").exists():
                rc, out = run_cmd(["git", "clone", "--depth", "1", "-q",
                                   f"https://github.com/{repo}", str(dest)], timeout=300)
                if rc != 0:
                    inv[key] = {"repo": repo, "subdir": subdir, "clone_error": clean(out)[:500]}
                    continue
            rc, commit = run_cmd(["git", "-C", str(dest), "rev-parse", "HEAD"], timeout=30)
            commit = commit.strip().splitlines()[0] if commit.strip() else ""
            lic = sorted(p.name for p in dest.iterdir()
                         if p.is_file() and p.name.lower().startswith(("license", "licence", "copying")))
            top = sorted(p.name for p in dest.iterdir() if not p.name.startswith("."))[:40]
            inv[key] = {"repo": repo, "subdir": subdir, "commit": commit,
                        "license_files": lic, "top_level": top}
            print(f"cloned {key} {commit[:12]}", flush=True)
        (self.results / "inventory.json").write_text(
            json.dumps(inv, ensure_ascii=False, indent=2), encoding="utf-8")
        return inv

    def repo_dir(self, key):
        _, subdir = REPOS[key]
        d = self.upstream / key
        return d / subdir if subdir else d

    # ---------- subscriptions ----------
    def fetch_sha(self):
        info = {}
        for alias, url in SUBS:
            try:
                with urllib.request.urlopen(url, timeout=30) as r:
                    data = r.read()
                info[alias] = {"sha256": hashlib.sha256(data).hexdigest(),
                               "bytes": len(data)}
            except Exception as e:  # noqa: BLE001
                info[alias] = {"error": str(e)}
        (self.results / "subscriptions.json").write_text(
            json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
        return info

    def convert(self):
        self.converted.mkdir(parents=True, exist_ok=True)
        arg = ",".join(f"{url}#{alias}" for alias, url in SUBS)
        rc, out = run_cmd([self.subconvert, "-u", arg, "-o", str(self.converted)], timeout=300)
        write_result(self.results, "_meta", "subconvert.log", out)
        if rc != 0:
            raise RuntimeError(f"subconvert rc={rc}: {clean(out)[:500]}")
        idx = json.loads((self.converted / "index.json").read_text(encoding="utf-8"))
        for entry in idx:
            self.index[entry["alias"]] = entry
        return idx

    # ---------- baseline (nodechecker, unlock only) ----------
    def collect_debug_traces(self, alias, since_ts=0):
        # -debug 轨迹（crash-logs/<run>/node-traces/*.json，工具侧已脱敏）→ 抽取关键平台行。
        # 多来源时节点轨迹写入各来源子 Sink 的运行目录，故扫描全部运行目录并按本次运行起始时间过滤。
        try:
            lines = []
            trace_files = sorted((Path.cwd() / "crash-logs").glob("*/node-traces/*.json"))
            for tf in trace_files:
                if since_ts and tf.stat().st_mtime < since_ts - 5:
                    continue
                try:
                    doc = json.loads(tf.read_text(encoding="utf-8"))
                except Exception:
                    continue
                for u in doc.get("unlock") or []:
                    if u.get("platform") in ("netflix", "gemini", "claude", "chatgpt_web",
                                             "chatgpt_android", "chatgpt_ios", "disney"):
                        lines.append(
                            f"#{doc.get('index')} {str(doc.get('name', ''))[:28]} {u.get('platform')} "
                            f"status={u.get('status')} outcome={u.get('outcome')} reason={u.get('reason')} "
                            f"region={u.get('region')} note={u.get('note')} evidence={u.get('evidence')} "
                            f"err={str(u.get('error'))[:150]}")
            if lines:
                write_result(self.results, "baseline", f"debug-{alias}.txt", "\n".join(lines))
        except Exception as e:  # noqa: BLE001
            print(f"debug collect {alias} failed: {e}", flush=True)

    def baseline(self):
        if yaml is None:
            raise RuntimeError("pyyaml missing")
        cfg = yaml.safe_load(Path("config.yaml").read_text(encoding="utf-8"))
        subs = list(SUBS)
        secret_url = os.environ.get("NC_SUB_URL", "").strip()
        if secret_url:
            subs.append(("secret-sub", secret_url))
        print(f"baseline aliases: {[a for a, _ in subs]}", flush=True)
        cfg["inputs"]["subscriptions"] = [u for _, u in subs]
        cfg["inputs"]["source_names"] = {u: a for a, u in subs}
        cfg["inputs"]["local_files"] = []
        cfg["inputs"]["manual_nodes"] = []
        cfg["network"]["preflight"] = False
        cfg["latency"]["enabled"] = False
        cfg["speedtest"]["enabled"] = False
        cfg["advanced"]["retry"]["enabled"] = False
        cfg["unlock"]["platforms"] = MEDIA_PLATFORMS
        cfg["unlock"]["enable_all_platforms"] = False
        cfg["unlock"]["timeout_sec"] = 10
        cfg["unlock"]["retries"] = 1
        cfgpath = self.work / "baseline-config.yaml"
        cfgpath.write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")

        outdir = self.results / "baseline"
        outdir.mkdir(parents=True, exist_ok=True)
        for alias, url in subs:
            out_csv = outdir / f"{alias}.csv"
            t0 = time.time()
            rc, out = run_cmd(
                [self.nodechecker, "-u", url, "-c", str(cfgpath),
                 "-o", str(out_csv), "-no-progress", "-no-color"],
                timeout=1800)
            write_result(self.results, "baseline", f"{alias}.log",
                         out.replace(url, f"[{alias}-subscription]"))
            print(f"baseline {alias} rc={rc} {time.time()-t0:.0f}s", flush=True)
            rows = []
            # split_by_source may append timestamp; find produced csv
            candidates = [out_csv] + sorted(outdir.glob(f"{alias}*.csv"))
            for cand in candidates:
                if cand.exists():
                    with open(cand, encoding="utf-8-sig", newline="") as f:
                        rows = list(csv.DictReader(f))
                    if cand != out_csv:
                        cand.rename(out_csv)
                    break
            self.baseline_rows[alias] = rows
            self.collect_debug_traces(alias, t0)
        # sample selection: rows with any unlocked mark first
        for alias, _ in subs:
            rows = self.baseline_rows.get(alias, [])
            def score(i_row):
                i, row = i_row
                n = sum(1 for k, v in row.items()
                        if k not in ("节点", "协议", "带宽(MB/s)", "TTFB(ms)", "P95(ms)", "地区", "状态备注")
                        and str(v).startswith("√"))
                return (0 if n > 0 else 1, i)
            order = [i + 1 for i, _ in sorted(enumerate(rows), key=score)]
            self.sample[alias] = order[: self.args.sample]
            self.sample_small[alias] = order[: self.args.sample_small]
            self.sample_openai[alias] = order[: self.args.openai_sample]
        (self.results / "baseline" / "samples.json").write_text(json.dumps(
            {"sample": self.sample, "sample_small": self.sample_small,
             "openai": self.sample_openai}, ensure_ascii=False, indent=2), encoding="utf-8")

    def node_yaml(self, alias, seq):
        entry = self.index[alias]
        for n in entry["nodes"]:
            if n["seq"] == seq and n.get("file"):
                return self.converted / alias / n["file"], n
        return None, None

    def run_per_node(self, alias_list, seqs, fn, label):
        """fn(alias, seq, node_entry, port) -> text. Returns combined text."""
        chunks = []
        for alias in alias_list:
            for seq in seqs.get(alias, []):
                path, entry = self.node_yaml(alias, seq)
                if path is None:
                    chunks.append(f"=== {alias} #{seq}: no node yaml (parse error?) ===")
                    continue
                name = entry["name"] if entry else "?"
                try:
                    with MihomoNode(self.mihomo, self.work) as m:
                        port = m.start(path)
                        text = fn(alias, seq, entry, port)
                except Exception as e:  # noqa: BLE001
                    text = f"adapter error: {e}"
                chunks.append(f"=== {alias} #{seq} {name} ===\n{text}")
                print(f"  {label} {alias}#{seq} done", flush=True)
        return "\n\n".join(chunks)

    # ---------- batch tools ----------
    def anixops(self):
        src = self.repo_dir("anixops")
        bindir = self.work / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        binary = bindir / "anix-speedtest"
        rc, out = run_cmd(["go", "build", "-o", str(binary), "./cmd/speedtest"],
                          timeout=600, cwd=str(src))
        if rc != 0:
            return f"build failed rc={rc}: {clean(out)[:800]}"
        chunks = []
        for alias, _ in SUBS:
            cfg = self.converted / alias / "all.yaml"
            outjson = self.work / f"anixops-{alias}.json"
            rc, out = run_cmd(
                [str(binary), "-f", str(cfg),
                 "-skip-latency", "-skip-speed", "-skip-iprisk", "-skip-dns",
                 "-skip-ssh", "-skip-topo", "-no-sign", "-no-ats", "-redact",
                 "-format", "json", "-o", str(outjson),
                 "-c", "8", "-timeout", "15s", "-availability-timeout", "15s",
                 "-q"],
                timeout=1500, cwd=str(self.work))
            chunks.append(f"=== {alias} rc={rc} ===\n{clean(out)[-4000:]}")
            if outjson.exists():
                # save redacted json (already -redact); strip any remaining IPs
                txt = outjson.read_text(encoding="utf-8", errors="replace")
                write_result(self.results, "anixops", f"{alias}.json", txt)
        return "\n".join(chunks)

    def subscheckpro(self):
        src = self.repo_dir("subscheckpro")
        bindir = self.work / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        binary = bindir / "subs-check-pro"
        rc, out = run_cmd(["go", "build", "-o", str(binary), "."], timeout=900, cwd=str(src))
        if rc != 0:
            return f"build failed rc={rc}: {clean(out)[:800]}"
        example = src / "config" / "config.yaml.example"
        base = yaml.safe_load(example.read_text(encoding="utf-8"))
        chunks = []
        for alias, url in SUBS:
            cfg = dict(base)
            cfg["sub-urls"] = [url]
            cfg["sub-urls-remote"] = []
            cfg["media-check"] = True
            cfg["platforms"] = ["openai", "gemini", "copilot", "youtube", "tiktok", "netflix", "disney"]
            cfg["speed-test-url"] = ""
            cfg["media-check-timeout"] = 10
            cfg["media-concurrent"] = 8
            cfg["alive-concurrent"] = 20
            cfg["cron-expression"] = ""
            cfg["check-interval"] = 100000
            cfg["update"] = False
            cfg["listen-port"] = ":18199"
            cfg["sub-store-port"] = ":18299"
            outdir = self.work / f"subscheck-{alias}"
            outdir.mkdir(parents=True, exist_ok=True)
            cfg["output-dir"] = str(outdir)
            cfgpath = self.work / f"subscheck-{alias}.yaml"
            cfgpath.write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
            # subs-check-pro 常驻运行（Run 阻塞等定时器）：poll 输出文件后杀掉
            logpath = self.work / f"subscheck-{alias}.log"
            with open(logpath, "wb") as lf:
                proc = subprocess.Popen([str(binary), "-f", str(cfgpath)],
                                        cwd=str(src), stdout=lf, stderr=subprocess.STDOUT,
                                        start_new_session=True)
                deadline = time.time() + 1200
                produced = False
                while time.time() < deadline:
                    if proc.poll() is not None:
                        break
                    try:
                        logtxt_now = logpath.read_text(encoding="utf-8", errors="replace")
                    except Exception:
                        logtxt_now = ""
                    if "检测完成" in logtxt_now:
                        produced = True
                        time.sleep(3)
                        break
                    time.sleep(5)
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                    proc.wait(timeout=15)
                except Exception:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except Exception:
                        pass
            logtxt = logpath.read_text(encoding="utf-8", errors="replace") if logpath.exists() else ""
            names = []
            cands = sorted(outdir.glob("*.yaml")) + sorted((outdir / "sub").glob("*.yaml"))
            for p in cands:
                try:
                    doc = yaml.safe_load(p.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if isinstance(doc, dict):
                    for proxy in doc.get("proxies") or []:
                        if isinstance(proxy, dict) and proxy.get("name"):
                            names.append(str(proxy["name"]))
            write_result(self.results, "subscheckpro", f"{alias}-names.txt",
                         "\n".join(names) + f"\n\n[produced={produced}]")
            chunks.append(f"=== {alias} produced={produced} named={len(names)} ===\n{clean(logtxt)[-3000:]}")
        return "\n".join(chunks)

    def nodepilot(self):
        src = self.repo_dir("nodepilot")
        # 直接用其 unlock.mjs 的 checkNode（适配器级，与其 Web/API 引擎共用同一 checkService）
        # 先在 src 下 npm ci（仅 js-yaml 依赖）
        rc, out = run_cmd(["npm", "ci", "--ignore-scripts"], timeout=600, cwd=str(src))
        if rc != 0:
            # 无 lockfile 变化时 ci 可能失败，回退 install
            rc, out = run_cmd(["npm", "install", "--ignore-scripts"], timeout=600, cwd=str(src))
            if rc != 0:
                return f"npm install failed rc={rc}: {clean(out)[:800]}"
        script = self.work / "nodepilot-check.mjs"
        script.write_text(
            "import { UNLOCK_SERVICES, checkNode } from "
            + json.dumps(str(src / "src" / "core" / "unlock.mjs"))
            + ";\n"
            "const port = Number(process.argv[2]);\n"
            "const only = (process.argv[3]||'').split(',').filter(Boolean);\n"
            "const svcs = only.length ? UNLOCK_SERVICES.filter(s=>only.includes(s.id)) : UNLOCK_SERVICES;\n"
            "const out = await checkNode(port, svcs, {timeoutMs: 12000});\n"
            "console.log(JSON.stringify(out));\n",
            encoding="utf-8")
        # 每个节点：mihomo all.yaml 多监听？这里用单节点 mihomo + checkNode(port)
        def fn(alias, seq, entry, port):
            rc2, out2 = run_cmd(["node", str(script), str(port)], timeout=420, cwd=str(src))
            return f"rc={rc2}\n{out2}"
        aliases = [a for a, _ in SUBS]
        text = self.run_per_node(aliases, self.sample, fn, "nodepilot")
        return text

    def proxysprint(self):
        src = self.repo_dir("proxysprint")
        # engine 直接调用：connection 指向转换后的 all.yaml，core 从 PATH 找 mihomo
        code = (
            "import sys, json, threading\n"
            f"sys.path.insert(0, {str(src)!r})\n"
            "import engine\n"
            "alias, cfgpath = sys.argv[1], sys.argv[2]\n"
            f"conn = {{'config_path': cfgpath, 'core_dir': '', 'controller': '', 'named_pipe': '', 'unix_socket': '', '_standalone': True, 'binary_path': {str(Path(self.mihomo).resolve())!r}}}\n"
            "sites = [s for s in engine.DEFAULT_SITES if s['id'] in ('chatgpt','youtube')]\n"
            "opts = dict(engine.DEFAULT_OPTIONS, regions=['us','jp','sg','hk','tw','kr','other'], rounds=1, workers=4, timeout=8)\n"
            "try:\n"
            "    cat = engine.catalog(conn)\n"
            "    print('CATALOG', json.dumps({'nodes': len(cat.get('nodes') or []), 'warnings': cat.get('warnings')}, ensure_ascii=False))\n"
            "    rep = engine.benchmark(conn, sites, opts, lambda *a, **k: None, threading.Event())\n"
            "    rows = [{k: r.get(k) for k in ('name','site_id','success_rate','eligible','samples')} for r in rep.get('rows', [])]\n"
            "    # samples 里可能含原因文本，保留 status 计数\n"
            "    for r in rows:\n"
            "        ss = r.get('samples') or []\n"
            "        r['samples'] = [{kk: s.get(kk) for kk in ('status','ok','success')} if isinstance(s, dict) else str(s)[:80] for s in ss]\n"
            "    print('REPORT', json.dumps(rows, ensure_ascii=False))\n"
            "except Exception as e:\n"
            "    print('ERROR', type(e).__name__, str(e)[:500])\n"
        )
        script = self.work / "proxysprint-run.py"
        script.write_text(code, encoding="utf-8")
        env = {"PATH": str(Path(self.mihomo).resolve().parent) + os.pathsep + os.environ.get("PATH", "")}
        chunks = []
        for alias, _ in SUBS:
            cfg = self.converted / alias / "all.yaml"
            rc, out = run_cmd([sys.executable, str(script), alias, str(cfg)],
                              timeout=1500, cwd=str(src), env=env)
            chunks.append(f"=== {alias} rc={rc} ===\n{clean(out)[-6000:]}")
        return "\n".join(chunks)

    def proxychecker(self):
        src = self.repo_dir("proxychecker")
        code = (
            "import sys, json\n"
            f"sys.path.insert(0, {str(src)!r})\n"
            "from proxy_check import ProxyCheckEngine, CheckConfig\n"
            "port, profile = sys.argv[1], sys.argv[2]\n"
            "cfg = CheckConfig(timeout=8, detect_timeout=5, check_rounds=1)\n"
            "eng = ProxyCheckEngine(cfg)\n"
            "res = eng.check_proxy_full(f'http://127.0.0.1:{port}', rounds=1, target_profile=profile)\n"
            "keep = ('valid','grade','service_reachable','api_reachable','cf_challenge','country','ip_type','target_profile','error','latency')\n"
            "print(json.dumps({k: res.get(k) for k in keep if res and k in res}, ensure_ascii=False))\n"
        )
        script = self.work / "proxychecker-run.py"
        script.write_text(code, encoding="utf-8")
        chunks = []
        for profile in ("openai", "gemini", "claude"):
            def fn(alias, seq, entry, port, profile=profile):
                rc2, out2 = run_cmd([sys.executable, str(script), str(port), profile],
                                    timeout=180, cwd=str(src))
                return f"profile={profile} rc={rc2}\n{out2}"
            text = self.run_per_node([a for a, _ in SUBS], self.sample_small, fn, f"proxychecker-{profile}")
            chunks.append(f"##### profile={profile} #####\n{text}")
        return "\n\n".join(chunks)

    # ---------- single-exit tools (per-node sample) ----------
    def shell_sample(self, key, seqs, make_cmd, timeout=420, extra_env=None):
        def fn(alias, seq, entry, port):
            cmd, cwd = make_cmd(alias, seq, entry, port)
            env = dict(extra_env or {})
            env.setdefault("TERM", "dumb")
            rc2, out2 = run_cmd(cmd, timeout=timeout, cwd=cwd, env=env)
            return f"rc={rc2}\n{out2}"
        return self.run_per_node([a for a, _ in SUBS], seqs, fn, key)

    def xykt_rrc(self):
        src = self.repo_dir("xykt-rrc")
        def make(alias, seq, entry, port):
            return (["bash", "-c", f"echo 0 | timeout {self.args.shell_timeout} bash check.sh -P http://127.0.0.1:{port} -M 4"],
                    str(src))
        return self.shell_sample("xykt-rrc", self.sample, make, timeout=self.args.shell_timeout + 60)

    def onestream_rrc(self):
        src = self.repo_dir("onestream-rrc")
        # 上游 check.sh 的 -F 分发块位于函数定义之前，-F 调用必报 command not found；
        # 改走交互菜单：0=跨国平台(Global)，10=AI 平台。
        chunks = []
        for label, choice in (("AI(menu=10)", "10"), ("Global(menu=0)", "0")):
            def make(alias, seq, entry, port, choice=choice):
                return (["bash", "-c",
                         f"printf '{choice}\\n' | timeout {self.args.shell_timeout} "
                         f"bash check.sh -P http://127.0.0.1:{port} -M 4"],
                        str(src))
            chunks.append(f"##### func={label} #####\n" +
                          self.shell_sample("onestream-rrc", self.sample_small, make,
                                            timeout=self.args.shell_timeout + 60))
        return "\n\n".join(chunks)

    def xykt_ipquality(self):
        src = self.repo_dir("xykt-ipquality")
        def make(alias, seq, entry, port):
            out = self.work / f"ipq-{alias}-{seq}.txt"
            # -y: 跳过交互确认; -p: 不生成报告链接; -4: 只测 IPv4; -x: 代理
            cmd = ["bash", "ip.sh", "-4", "-y", "-p", "-n", "-l", "cn", "-x", f"http://127.0.0.1:{port}"]
            return (cmd, str(src))
        return self.shell_sample("xykt-ipquality", self.sample_small, make, timeout=600)

    def nkeonkeo_mut(self):
        src = self.repo_dir("nkeonkeo-mut")
        bindir = self.work / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        binary = bindir / "mut"
        rc, out = run_cmd(["go", "build", "-o", str(binary), "./cli"], timeout=600, cwd=str(src))
        if rc != 0:
            return f"build failed rc={rc}: {clean(out)[:800]}"
        def make(alias, seq, entry, port):
            return ([str(binary), "-m", "4", "--http-proxy", f"http://127.0.0.1:{port}"], str(src))
        return self.shell_sample("nkeonkeo-mut", self.sample_small, make, timeout=420)

    def oneclickvirt_ut(self):
        src = self.repo_dir("oneclickvirt-ut")
        bindir = self.work / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        binary = bindir / "ut"
        rc, out = run_cmd(["go", "build", "-o", str(binary), "./cmd"], timeout=900, cwd=str(src))
        if rc != 0:
            return f"build failed rc={rc}: {clean(out)[:800]}"
        def make(alias, seq, entry, port):
            return ([str(binary), "-m", "4", "-conc", "8",
                     "-json", "-timeout", "3m", "-http-proxy", f"http://127.0.0.1:{port}"],
                    str(src))
        return self.shell_sample("oneclickvirt-ut", self.sample_small, make, timeout=420)

    def openai_checker(self):
        src = self.repo_dir("openai-checker")
        def make(alias, seq, entry, port):
            env = {"https_proxy": f"http://127.0.0.1:{port}", "http_proxy": f"http://127.0.0.1:{port}",
                   "HTTPS_PROXY": f"http://127.0.0.1:{port}", "HTTP_PROXY": f"http://127.0.0.1:{port}"}
            return (["bash", "openai.sh"], str(src))
        # shell_sample 不支持 per-call env，改手写
        chunks = []
        for alias, _ in SUBS:
            for seq in self.sample_openai.get(alias, []):
                path, entry = self.node_yaml(alias, seq)
                if path is None:
                    continue
                try:
                    with MihomoNode(self.mihomo, self.work) as m:
                        port = m.start(path)
                        env = {"https_proxy": f"http://127.0.0.1:{port}",
                               "http_proxy": f"http://127.0.0.1:{port}",
                               "HTTPS_PROXY": f"http://127.0.0.1:{port}",
                               "HTTP_PROXY": f"http://127.0.0.1:{port}", "TERM": "dumb"}
                        rc2, out2 = run_cmd(["bash", "openai.sh"], timeout=300, cwd=str(src), env=env)
                except Exception as e:  # noqa: BLE001
                    rc2, out2 = -1, f"adapter error: {e}"
                chunks.append(f"=== {alias} #{seq} {entry['name'] if entry else '?'} rc={rc2} ===\n{out2}")
        return "\n\n".join(chunks)

    def shenguanqing(self):
        src = self.repo_dir("shenguanqing")
        # Node 全局 fetch 默认不走环境代理：用 undici ProxyAgent bootstrap，
        # 经 NODE_OPTIONS 注入到 cli 派生的每个子 node 进程。
        bootdir = self.work / "undici-boot"
        bootdir.mkdir(parents=True, exist_ok=True)
        (bootdir / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")
        rc, out = run_cmd(["npm", "install", "undici"], timeout=300, cwd=str(bootdir))
        if rc != 0:
            return f"undici install failed: {clean(out)[:500]}"
        boot = bootdir / "boot.mjs"
        boot.write_text(
            "import {ProxyAgent, setGlobalDispatcher} from 'undici';\n"
            "const p = process.env.HTTPS_PROXY || process.env.https_proxy;\n"
            "if (p) setGlobalDispatcher(new ProxyAgent(p));\n",
            encoding="utf-8")
        chunks = []
        for alias, _ in SUBS:
            for seq in self.sample.get(alias, []):
                path, entry = self.node_yaml(alias, seq)
                if path is None:
                    continue
                try:
                    with MihomoNode(self.mihomo, self.work) as m:
                        port = m.start(path)
                        env = {"HTTPS_PROXY": f"http://127.0.0.1:{port}",
                               "https_proxy": f"http://127.0.0.1:{port}",
                               "NODE_OPTIONS": f"--import {boot}",
                               "TERM": "dumb"}
                        rc2, out2 = run_cmd(["node", "cli/check.js", "all"], timeout=240,
                                            cwd=str(src), env=env)
                except Exception as e:  # noqa: BLE001
                    rc2, out2 = -1, f"adapter error: {e}"
                chunks.append(f"=== {alias} #{seq} {entry['name'] if entry else '?'} rc={rc2} ===\n{out2}")
        return "\n\n".join(chunks)

    def netflix_verify(self):
        src = self.repo_dir("netflix-verify")
        bindir = self.work / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        binary = bindir / "netflix-verify"
        rc, out = run_cmd(["go", "build", "-o", str(binary), "."], timeout=600, cwd=str(src))
        if rc != 0:
            return f"build failed rc={rc}: {clean(out)[:800]}"
        def make(alias, seq, entry, port):
            return ([str(binary), "-proxy", f"http://127.0.0.1:{port}"], str(src))
        return self.shell_sample("netflix-verify", self.sample, make, timeout=180)

    # ---------- source-only projects ----------
    def source_only(self, key):
        src = self.repo_dir(key)
        if key == "bestsub":
            rc, out = run_cmd(["grep", "-rn", "const Type", "pkg/probe/"], timeout=30, cwd=str(src))
            return f"probe types (grep):\n{out}\nno media/AI checker registered; nothing to run for unlock."
        if key == "singbox-speedtest":
            rc, out = run_cmd(["grep", "-n", "add_argument", "singbox_speedtest.py"], timeout=30, cwd=str(src))
            return f"CLI args (grep):\n{out}\ndownload-speed only; no media/AI unlock checker found."
        if key == "mmwx-speedtest":
            rc, out = run_cmd(["grep", "-n", "master", "main.go"], timeout=30, cwd=str(src))
            return f"requires -master/-token pairing with a controller; download tester only.\n{out[:1500]}"
        if key == "liquid-prism":
            files = sorted(str(p.relative_to(src)) for p in src.rglob("*") if p.is_file() and ".git" not in str(p))
            return "repo contains only install scripts/readme/screenshots, no gateway/checker source:\n" + "\n".join(files[:40])
        if key == "ip-quality-check-1837620622":
            rc, out = run_cmd(["npm", "install", "--ignore-scripts"], timeout=600, cwd=str(src))
            if rc != 0:
                return f"npm install rc={rc}: {clean(out)[:600]}"
            rc2, out2 = run_cmd(["npm", "run", "build"], timeout=300, cwd=str(src))
            return (f"Cloudflare Worker; checks caller's own egress only (no per-node input).\n"
                    f"build rc={rc2}:\n{clean(out2)[-1500:]}")
        if key == "yt1988-unlock-check":
            rc, out = run_cmd(["npm", "install", "--ignore-scripts"], timeout=600, cwd=str(src))
            if rc != 0:
                return f"npm install rc={rc}: {clean(out)[:600]}"
            rc2, out2 = run_cmd(["npm", "test"], timeout=600, cwd=str(src))
            return (f"browser static page (150 services via browser fetch); not run per-node in CI.\n"
                    f"npm test rc={rc2}:\n{clean(out2)[-2000:]}")
        if key == "vpncheck":
            rc, out = run_cmd([sys.executable, "-m", "py_compile", "vpncheck.py"], timeout=60, cwd=str(src))
            return (f"Windows Win32 GUI tool (AI-link monitor via current Clash node); cannot run on Linux CI.\n"
                    f"py_compile rc={rc}: {clean(out)[:400]}")
        return "source-only"

    # ---------- main ----------
    def main(self):
        self.results.mkdir(parents=True, exist_ok=True)
        self.work.mkdir(parents=True, exist_ok=True)
        t_all = time.time()
        try:
            self.clone_all()
        except Exception as e:  # noqa: BLE001
            self.record("_clone", "failed", str(e))
        try:
            self.fetch_sha()
        except Exception as e:  # noqa: BLE001
            self.record("_fetch_sha", "failed", str(e))
        try:
            self.convert()
        except Exception as e:  # noqa: BLE001
            self.record("_convert", "failed", str(e))
            raise

        steps = [
            ("baseline", self.baseline),
            ("anixops", self.anixops),
            ("subscheckpro", self.subscheckpro),
            ("nodepilot", self.nodepilot),
            ("proxysprint", self.proxysprint),
            ("proxychecker", self.proxychecker),
            ("xykt-rrc", self.xykt_rrc),
            ("onestream-rrc", self.onestream_rrc),
            ("xykt-ipquality", self.xykt_ipquality),
            ("nkeonkeo-mut", self.nkeonkeo_mut),
            ("oneclickvirt-ut", self.oneclickvirt_ut),
            ("openai-checker", self.openai_checker),
            ("shenguanqing", self.shenguanqing),
            ("netflix-verify", self.netflix_verify),
        ]
        for key, fn in steps:
            if not self.enabled(key):
                continue
            t0 = time.time()
            try:
                text = fn()
                write_result(self.results, key, "output.txt", text or "")
                status = "ok" if text and "failed" not in text[:200].lower() else "partial"
                self.record(key, status, clean(text)[:300].replace("\n", " "), time.time() - t0)
            except Exception as e:  # noqa: BLE001
                write_result(self.results, key, "output.txt", f"driver error: {e}")
                self.record(key, "failed", str(e), time.time() - t0)

        for key in ("bestsub", "singbox-speedtest", "mmwx-speedtest", "liquid-prism",
                    "ip-quality-check-1837620622", "yt1988-unlock-check", "vpncheck"):
            if not self.enabled(key):
                continue
            t0 = time.time()
            try:
                text = self.source_only(key)
                write_result(self.results, key, "output.txt", text or "")
                self.record(key, "source-only", clean(text)[:300].replace("\n", " "), time.time() - t0)
            except Exception as e:  # noqa: BLE001
                self.record(key, "failed", str(e), time.time() - t0)

        self.record("_total", "done", f"elapsed={time.time()-t_all:.0f}s", time.time() - t_all)
        return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.environ.get("RESEARCH_WORK", "research-work"))
    ap.add_argument("--results", default="results")
    ap.add_argument("--sample", type=int, default=3)
    ap.add_argument("--sample-small", type=int, default=2)
    ap.add_argument("--openai-sample", type=int, default=6)
    ap.add_argument("--shell-timeout", type=int, default=420)
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    return Driver(args).main()


if __name__ == "__main__":
    sys.exit(main())
