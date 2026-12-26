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
rspec = importlib.util.spec_from_file_location("bench_resources", os.path.join(HERE, "resources.py"))
res = importlib.util.module_from_spec(rspec)
rspec.loader.exec_module(res)


class BenchTests(unittest.TestCase):
    def test_fmt_and_winner(self):
        self.assertEqual(run.fmt([]), "n/a")
        self.assertEqual(run.fmt([1.0, 2.0, 3.0]), "2.00 [1.00..3.00]")
        self.assertEqual(run.winner([1, 2], [3, 4]), "Blood wins")
        self.assertEqual(run.winner([3, 4], [1, 2]), "Go wins")
        self.assertEqual(run.winner([1, 3], [2, 4]), "no clear difference")
        self.assertEqual(run.winner([], [1]), "n/a")

    def test_parse_size(self):
        self.assertEqual(run.parse_size("100"), 100)
        self.assertEqual(run.parse_size("1KB"), 1000)
        self.assertEqual(run.parse_size("2MB"), 2_000_000)
        self.assertEqual(run.parse_size("1GB"), 1_000_000_000)
        with self.assertRaises(run.BenchError):
            run.parse_size("nope")

    def test_command_display_hides_paths(self):
        self.assertEqual(run.command_display(["--out", "/tmp/out", "--size", "1MB"]),
                         "python3 benchmark/run.py --out '<dir>' --size 1MB")
        self.assertEqual(run.command_display(["/abs/path"]),
                         "python3 benchmark/run.py '<path>'")

    def test_markdown_and_sanitizer(self):
        meta = {"command": "python3 benchmark/run.py", "date": "2026-01-01 00:00:00 UTC",
                "git_commit": "abc123", "git_dirty": False, "blood_version": "blood 0.0.23",
                "go_version": "go1.27.5", "tailscale_version": "v1.2.3", "os": "Linux test",
                "cpu_model": "Test CPU", "cpu_cores": 4, "ram_gib": 8.0,
                "load_before": "0.10 0.20 0.30", "load_after": "0.10 0.20 0.30",
                "size": 1000, "runs": 2, "only": [], "high_load_warning": False,
                "binary_sizes": {
                    "go": {"bytes": 100, "release_bytes": 100, "flags": "go build", "stripped": "yes"},
                    "blood": {"bytes": 50, "release_bytes": 60, "flags": "blood build", "stripped": "yes (strip)"}}}
        rows = []
        for path in ("direct", "relay"):
            for op in ("up", "down"):
                for tag in ("go/go", "go/blood", "blood/go", "blood/blood"):
                    for rnd in range(2):
                        rows.append({"kind": "tsnet", "op": op, "path": path,
                                     "server": tag.split("/")[0], "client": tag.split("/")[1],
                                     "pair": tag, "warmup": False, "run": rnd,
                                     "mbps": 20.0 + rnd if tag == "go/go" else 10.0 + rnd,
                                     "sender_cpu_s_per_gb": 1.0 + rnd, "receiver_cpu_s_per_gb": 2.0 + rnd,
                                     "server_idle_rss_bytes": 1000, "client_idle_rss_bytes": 1100,
                                     "server_peak_rss_bytes": 2000 + rnd, "client_peak_rss_bytes": 2100 + rnd})
        md = run.build_markdown(meta, rows)
        for heading in ("## Throughput", "## Binary size", "## CPU seconds per GB", "## Memory", "## Verdict summary"):
            self.assertIn(heading, md)
        self.assertIn("Go/Go vs Blood/Blood", md)
        self.assertIn("no clear difference", md)
        run.sanitize(md, "md")
        run.sanitize(json.dumps({"meta": meta, "raw": rows}), "json")
        for bad in ("address 100.64.0.9", "host " + run.socket.gethostname(), "tail-scale.ts.net", "tskey-auth-secret"):
            with self.assertRaises(run.BenchError):
                run.sanitize(bad, "test")


if __name__ == "__main__":
    unittest.main()
