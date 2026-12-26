#!/usr/bin/env python3
"""Unit tests for the pure statistics, verdict, sanitizer and markdown code in run.py."""
import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("bench_run", os.path.join(HERE, "run.py"))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)


class StatsTests(unittest.TestCase):
    def test_fmt_stat(self):
        self.assertEqual(run.fmt_stat([]), "n/a")
        self.assertEqual(run.fmt_stat([1.0, 2.0, 3.0]), "2.00 [1.00..3.00]")

    def test_winner_disjoint_and_overlap(self):
        self.assertEqual(run.winner([1, 2], [3, 4], True), "Blood wins")
        self.assertEqual(run.winner([3, 4], [1, 2], True), "Go wins")
        self.assertEqual(run.winner([1, 3], [2, 4], True), "no clear difference")
        self.assertEqual(run.winner([3, 4], [1, 2], False), "Blood wins")
        self.assertEqual(run.winner([1, 2], [3, 4], False), "Go wins")
        self.assertEqual(run.winner([1, 3], [2, 4], False), "no clear difference")

    def test_parse_size(self):
        self.assertEqual(run.parse_size("100"), 100)
        self.assertEqual(run.parse_size("1KB"), 1000)
        self.assertEqual(run.parse_size("2MB"), 2_000_000)
        self.assertEqual(run.parse_size("1GB"), 1_000_000_000)
        with self.assertRaises(run.BenchError):
            run.parse_size("nope")

    def test_command_display_hides_paths(self):
        cmd = run.command_display(["--out", "/tmp/private/out", "--only", "tsnet/up/direct"])
        self.assertEqual(cmd, "python3 benchmark/run.py --out '<dir>' --only tsnet/up/direct")
        cmd2 = run.command_display(["/abs/path"])
        self.assertEqual(cmd2, "python3 benchmark/run.py '<path>'")


class MarkdownTests(unittest.TestCase):
    def meta(self):
        return {
            "command": "python3 benchmark/run.py",
            "date": "2026-01-01 00:00:00 UTC",
            "git_commit": "abc123",
            "git_dirty": False,
            "blood_version": "blood 0.0.23",
            "go_version": "go1.27.5",
            "tailscale_version": "v1.2.3",
            "tailcat_version": "v1.2.4",
            "os": "Linux test",
            "cpu_model": "Test CPU",
            "cpu_cores": 4,
            "ram_gib": 8.0,
            "load_before": "0.10 0.20 0.30",
            "load_after": "0.10 0.20 0.30",
            "load_start": "0.10 0.20 0.30",
            "size": 1000,
            "runs": 2,
            "quick": True,
            "only": [],
            "high_load_warning": False,
        }

    def raw(self):
        rows = []
        for path in ("direct", "relay"):
            for op in ("up", "down"):
                for pair in ("go/go", "go/blood", "blood/go", "blood/blood"):
                    for rnd in range(2):
                        rows.append({
                            "kind": "tsnet", "op": op, "path": path,
                            "server": pair.split("/")[0], "client": pair.split("/")[1],
                            "pair": pair, "warmup": False, "run": rnd,
                            "mbps": 10.0 + rnd if pair == "go/go" else 20.0 + rnd,
                            "seconds": 1.0,
                            "server_cpu_s_per_gb": 1.0 + rnd,
                            "client_cpu_s_per_gb": 2.0 + rnd,
                            "server_rss_mb": 10.0 + rnd,
                            "client_rss_mb": 11.0 + rnd,
                            "server_node_start_ms": 100.0 + rnd,
                            "client_node_start_ms": 101.0 + rnd,
                        })
        for path in ("direct", "relay"):
            for pair in ("go/go", "go/blood", "blood/go", "blood/blood"):
                for rnd in range(2):
                    rows.append({
                        "kind": "tsnet", "op": "latency", "path": path,
                        "server": pair.split("/")[0], "client": pair.split("/")[1],
                        "pair": pair, "warmup": False, "run": rnd,
                        "p50_ms": 0.5, "p99_ms": 1.0, "connect_ms": 2.0,
                        "server_node_start_ms": 100.0 + rnd,
                        "client_node_start_ms": 101.0 + rnd,
                    })
        for path in ("direct",):
            for op in ("up", "down"):
                for pair in ("go/go", "blood/blood"):
                    rows.append({
                        "kind": "tailcat", "op": op, "path": path,
                        "server": pair.split("/")[0], "client": pair.split("/")[1],
                        "pair": pair, "warmup": False, "run": 0,
                        "mbps": 15.0, "seconds": 1.0,
                        "server_cpu_s_per_gb": 1.0, "client_cpu_s_per_gb": 1.5,
                        "server_rss_mb": 5.0, "client_rss_mb": 6.0,
                    })
        return rows

    def test_markdown_has_sections_and_verdicts(self):
        md = run.build_markdown(self.meta(), self.raw())
        for heading in ("## Throughput", "## CPU seconds per GB", "## Peak RSS",
                        "## Round-trip latency and connection setup",
                        "## Node start to Running", "## Verdict summary"):
            self.assertIn(heading, md)
        self.assertIn("no clear difference", md)
        self.assertIn("Go/Go vs Blood/Blood", md)
        self.assertIn("server: no clear difference; client: no clear difference", md)
        run.check_safe_text(md, "md")
        run.check_safe_text(json.dumps({"meta": self.meta(), "raw": self.raw()}), "json")

    def test_sanitizer_rejects_private_values(self):
        with self.assertRaises(run.BenchError):
            run.check_safe_text("address 100.64.0.9", "test")
        with self.assertRaises(run.BenchError):
            run.check_safe_text("host " + run.socket.gethostname() + " here", "test")
        with self.assertRaises(run.BenchError):
            run.check_safe_text("tailnet tail-scale.ts.net", "test")
        with self.assertRaises(run.BenchError):
            run.check_safe_text("auth tskey-auth-secret", "test")


if __name__ == "__main__":
    unittest.main()
