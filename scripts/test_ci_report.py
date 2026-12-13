#!/usr/bin/env python3
"""scripts/ci_report.py 的自测（stdlib unittest，无第三方依赖）。

跑法：python3 scripts/test_ci_report.py
"""
import contextlib
import io
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ci_report  # noqa: E402

HEADER = [
    "节点", "协议", "入口地址", "带宽(MB/s)", "TTFB(ms)", "P95(ms)", "地区",
    "核心归属", "接入用途", "IP标签", "ChatGPT网页", "Netflix",
]
ROWS = [
    ["secret-node-1", "vless", "10.1.1.1:443", "0", "95", "100", "HK", "原生", "广播", "无", "√", "√ HK"],
    ["secret-node-2", "vless", "10.1.1.2:443", "0", "120", "130", "JP", "原生", "广播", "-", "×", "-"],
    ["secret-node-3", "ss", "10.1.1.3:443", "6.5", "300", "400", "SG", "-", "-", "-", "-", "×"],
]


class ReportTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._tmp.name)
        (self.dir / "output").mkdir()
        # UTF-8 BOM + 逗号分隔，和真实导出保持一致
        body = "\n".join(",".join(cell for cell in row) for row in [HEADER] + ROWS)
        (self.dir / "output" / "result.csv").write_text("\ufeff" + body + "\n", encoding="utf-8")
        self._cwd = os.getcwd()
        os.chdir(self.dir)

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def render(self, mode, out="body.md"):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ci_report.main(["--mode", mode, "--out", out, "--run-url", "run://1"]), 0)
        return (self.dir / out).read_text(encoding="utf-8")

    def test_summary_has_aggregates_but_no_node_identity(self):
        body = self.render("summary")
        self.assertIn("节点行数：3", body)
        self.assertIn("带宽测出：1（33%）", body)
        self.assertIn("ChatGPT网页: √1 ×1 -1 → 50%", body)
        # 节点名、入口地址绝不出现在摘要里
        self.assertNotIn("secret-node", body)
        self.assertNotIn("10.1.1.1", body)
        # 归属/用途/标签不是判定列，不能混进解锁成功率
        for meta in ("核心归属", "接入用途", "IP标签"):
            self.assertNotIn(meta, body)

    def test_summary_zero_bandwidth_counts_as_unmeasured(self):
        body = self.render("summary")
        self.assertIn("0（未测出）: 2", body)
        self.assertIn("<1: 0", body)

    def test_full_mode_inlines_csv(self):
        body = self.render("full")
        self.assertIn("```csv", body)
        self.assertIn("secret-node-1", body)

    def test_default_mode_is_full(self):
        # 默认口径必须等于历史行为：不指定 --mode 时内联 CSV。
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ci_report.main(["--out", "d.md"]), 0)
        body = (self.dir / "d.md").read_text(encoding="utf-8")
        self.assertIn("发布模式：full", body)
        self.assertIn("```csv", body)

    def test_none_mode_writes_nothing(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ci_report.main(["--mode", "none", "--out", "none.md"]), 0)
        self.assertFalse((self.dir / "none.md").exists())

    def test_budget_truncation_keeps_run_link(self):
        body = ci_report.fit_budget(["运行：run://1", "", "x" * 500], budget=300)
        self.assertTrue(body.startswith("运行：run://1"))
        self.assertIn("正文超出 Issue 上限", body)
        self.assertLess(len(body), 400)


if __name__ == "__main__":
    unittest.main()
