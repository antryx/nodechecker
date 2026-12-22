import base64
import csv
import io
import json
import unittest
from unittest import mock
import urllib.error
import zipfile

import analyze_artifact as artifact


HEADERS = ["节点", "协议", "带宽(MB/s)", "TTFB(ms)", "P95(ms)", "地区", "核心归属", "ChatGPT网页", "Netflix"]


def csv_bytes(rows, headers=HEADERS, bom=True):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(headers)
    writer.writerows(rows)
    return (b"\xef\xbb\xbf" if bom else b"") + out.getvalue().encode()


def archive_bytes(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return out.getvalue()


class ArtifactAnalysisTest(unittest.TestCase):
    def test_archive_summary_is_aggregate_only(self):
        rows = [
            ["node-secret", "vless", "1.25", "120", "80", "🇺🇸 US", "原生", "√ US", "×"],
            ["https://user:fakepass@example.com", "trojan", "0.00", "0", "-", "-", "-", "-", "-"],
        ]
        evidence = {"run_id": "42", "parsed_nodes": 2, "sources": 1, "rows": 2, "alive": 1,
                    "dead": 1, "csv_files": 1, "speed": {"enabled": True, "bandwidth_positive": 1,
                    "zero_bandwidth": 1, "failed": 0}, "failure_reasons": {"超时": 1, "private": 9}}
        data = archive_bytes({"output/raw.githubusercontent.com_Barabama_FreeNodes_cfmem_20261222.csv": csv_bytes(rows),
                              "arena-evidence.json": json.dumps(evidence).encode(),
                              "checker.log": b"node-secret https://user:fakepass@example.com"})
        result = artifact.analyze_archive(data, "42", 9)
        self.assertTrue(result["evidence_matches"])
        self.assertTrue(result["headers_consistent"])
        self.assertTrue(result["all_bom"])
        self.assertEqual((result["csv_files"], result["rows"], result["bad_width"]), (1, 2, 0))
        source = result["sources"][0]
        self.assertEqual(source["source"], "cfmem")
        self.assertEqual(source["protocols"], {"trojan": 1, "vless": 1})
        self.assertEqual(source["regions"], {"US": 1})
        self.assertEqual((source["ttfb_positive"], source["bandwidth_positive"], source["bandwidth_zero"]), (1, 1, 1))
        self.assertEqual((source["bandwidth_zero_alive"], source["bandwidth_invalid"]), (0, 0))
        self.assertEqual(source["platforms"]["ChatGPT网页"], {"yes": 1, "no": 0, "unknown": 1})
        self.assertEqual(source["platforms"]["Netflix"], {"yes": 0, "no": 1, "unknown": 1})
        self.assertEqual(source["risk"]["核心归属"], {"observed": 1, "unknown": 1})
        self.assertEqual(result["totals"]["bandwidth_positive"], 1)
        self.assertEqual(result["totals"]["platforms"]["ChatGPT网页"], {"yes": 1, "no": 0, "unknown": 1})
        self.assertEqual(result["evidence"]["failure_reasons"], {"超时": 1})
        rendered = json.dumps(result, ensure_ascii=False)
        for secret in ("node-secret", "fakepass", "example.com", "private", "checker.log"):
            self.assertNotIn(secret, rendered)

    def test_alive_zero_bandwidth_is_distinct_from_dead_zero(self):
        rows = [["node1", "vless", "0.00", "120", "-", "-", "-", "-", "-"],
                ["node2", "vless", "0.00", "0", "-", "-", "-", "-", "-"]]
        data = archive_bytes({"output/raw.githubusercontent.com_free-nodes_123.csv": csv_bytes(rows)})
        result = artifact.analyze_archive(data, "42", 9)
        source = result["sources"][0]
        self.assertEqual(source["source"], "v2free")
        self.assertEqual((source["bandwidth_zero"], source["bandwidth_zero_alive"]), (2, 1))

    def test_unknown_headers_and_protocols_are_not_echoed(self):
        headers = HEADERS + ["private-header"]
        row = ["node-secret", "private-protocol", "bad", "-", "-", "-", "-", "-", "-", "private-value"]
        result = artifact.analyze_archive(archive_bytes({"output/unknown.csv": csv_bytes([row], headers)}), "42", 9)
        source = result["sources"][0]
        self.assertEqual(source["headers"][-1], "[unknown]")
        self.assertEqual(source["protocols"], {"other": 1})
        self.assertEqual(source["bandwidth_positive"], 0)
        self.assertNotIn("private", json.dumps(result))

    def test_bad_width_and_missing_evidence_are_reported(self):
        data = archive_bytes({"output/clashstair.csv": csv_bytes([["node", "vless"]], bom=False)})
        result = artifact.analyze_archive(data, "42", 9)
        self.assertEqual(result["bad_width"], 1)
        self.assertFalse(result["all_bom"])
        self.assertFalse(result["evidence_matches"])
        self.assertEqual(result["sources"][0]["source"], "clashstair")

    def test_fetch_selects_unique_artifact_and_constructs_safe_url(self):
        listing = {"artifacts": [{"id": 8, "name": "other", "expired": False},
                                 {"id": 9, "name": artifact.ARTIFACT_NAME, "expired": False}]}
        with mock.patch.object(artifact, "api_get", side_effect=[json.dumps(listing).encode(), b"zip"]):
            self.assertEqual(artifact.fetch_artifact("owner/repo", "42"), (9, b"zip"))
        with mock.patch.object(artifact, "api_get", return_value=json.dumps({"artifacts": []}).encode()), \
             self.assertRaises(artifact.ArtifactError):
            artifact.fetch_artifact("owner/repo", "42")

    def test_redirect_does_not_forward_github_headers(self):
        redirect = urllib.error.HTTPError("https://api.github.com/test", 302, "redirect", {"Location": "https://production.blob.core.windows.net/actions-results/file.zip?sig=private"}, None)
        with mock.patch.object(artifact, "github_token", return_value="fake-token"), \
             mock.patch.object(artifact, "read_response", side_effect=[redirect, b"zip"]) as read:
            self.assertEqual(artifact.api_get("https://api.github.com/test"), b"zip")
        api = read.call_args_list[0].args[0]
        self.assertEqual(api.get_header("Authorization"), "Bearer fake-token")
        storage = read.call_args.args[0]
        self.assertEqual(storage.get_header("User-agent"), "nodechecker-arena")
        self.assertIsNone(storage.get_header("Accept"))
        self.assertIsNone(storage.get_header("X-github-api-version"))
        self.assertIsNone(storage.get_header("Authorization"))

    def test_checkout_token_is_read_only_in_actions(self):
        encoded = base64.b64encode(b"x-access-token:fake-token").decode()
        result = type("Result", (), {"returncode": 0, "stdout": "AUTHORIZATION: basic " + encoded})()
        with mock.patch.dict(artifact.os.environ, {"GITHUB_ACTIONS": "true"}, clear=True), \
             mock.patch.object(artifact.subprocess, "run", return_value=result):
            self.assertEqual(artifact.github_token(), "fake-token")
        with mock.patch.dict(artifact.os.environ, {}, clear=True), \
             mock.patch.object(artifact.subprocess, "run") as run:
            self.assertIsNone(artifact.github_token())
        run.assert_not_called()

    def test_invalid_run_and_non_github_url_rejected(self):
        for value in ("0", "-1", "abc", "42;echo"):
            with self.subTest(value=value), self.assertRaises(artifact.ArtifactError):
                artifact.positive_run_id(value)
        with self.assertRaises(artifact.ArtifactError):
            artifact.api_get("https://example.com/artifact")


if __name__ == "__main__":
    unittest.main()
