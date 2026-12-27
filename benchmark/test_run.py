#!/usr/bin/env python3
"""Unit tests for the pure statistics, verdict, sanitizer and markdown code in run.py."""
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import readme

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("bench_run", os.path.join(HERE, "run.py"))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)
rspec = importlib.util.spec_from_file_location("bench_resources", os.path.join(HERE, "resources.py"))
res = importlib.util.module_from_spec(rspec)
rspec.loader.exec_module(res)


class BenchTests(unittest.TestCase):
    def test_only_full_published_runs_refresh_readme(self):
        data = json.loads((Path(HERE) / "results.json").read_text(encoding="utf-8"))
        tmp = Path(HERE).parent / ".tmp.dontcommit" / "benchmark-tests"
        tmp.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=tmp) as directory:
            root = Path(directory)
            published = root / "benchmark"
            doc = root / "README.md"
            original = f"Intro\n{readme.START}\nstale\n{readme.END}\nOutro"
            doc.write_text(original, encoding="utf-8")
            with patch.object(run, "ROOT", directory), patch.object(run, "HERE", str(published)), \
                    patch.object(readme, "README", doc):
                run.write_results(root / "experiment", data)
                run.write_results(published, dict(data, meta=dict(data["meta"], only=["delay"])))
                run.write_results(published, dict(data, failures=[{"case": "direct", "pair": "go/go", "error": "failed"}]))
                self.assertFalse(published.exists())
                self.assertEqual(doc.read_text(encoding="utf-8"), original)
                run.write_results(published, data)
                saved = json.loads((published / "results.json").read_text(encoding="utf-8"))
                self.assertEqual(doc.read_text(encoding="utf-8"), readme.updated(original, saved))

    def test_published_readme_matches_results(self):
        data = json.loads((Path(HERE) / "results.json").read_text(encoding="utf-8"))
        text = readme.README.read_text(encoding="utf-8")
        self.assertEqual(readme.updated(text, data), text, "Run python3 benchmark/readme.py")
        with self.assertRaises(ValueError):
            readme.summary(dict(data, failures=["failed transfer"]))
        with self.assertRaises(ValueError):
            readme.summary(dict(data, meta=dict(data["meta"], only=["tsnet/up/direct"])))

    def test_readme_comparison(self):
        self.assertEqual(readme.comparison([2], [1], True), "**2.00×** throughput")
        self.assertEqual(readme.comparison([1], [2], False), "**50.0%** less")
        self.assertEqual(readme.comparison([2], [1], False), "**100.0%** more")
        self.assertEqual(readme.comparison([1, 3], [2, 4], False), "No clear difference")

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
        delay_rows = []
        for mode in ("idle", "loaded"):
            for tag in ("go/go", "go/blood", "blood/go", "blood/blood"):
                for rnd in range(2):
                    delay_rows.append({"kind": "delay", "case": mode + "/direct", "path": "direct",
                                       "mode": mode, "pair": tag, "run": rnd, "p50_us": 100.0 + rnd,
                                       "p99_us": 200.0 + rnd, "max_us": 300.0 + rnd,
                                       "load_mbps": 50.0 + rnd if mode == "loaded" else None})
        md = run.build_markdown(meta, rows, delay_rows)
        self.assertLessEqual(len(run.report.summary_lines(meta, rows, delay_rows)), 12)
        for heading in ("## Throughput", "## Binary size", "## CPU seconds per GB", "## Memory", "## Delay"):
            self.assertIn(heading, md)
        self.assertNotIn("## Verdict summary", md)
        self.assertIn("Go/Go vs Blood/Blood", md)
        self.assertIn("no clear difference", md)
        # The Go/Go vs Blood/Blood verdict appears once per workload, not on every pair row.
        throughput = md.split("## Throughput", 1)[1].split("## Binary size", 1)[0]
        self.assertEqual(throughput.count("Go wins"), 4)
        for tag in ("go/blood", "blood/go", "blood/blood"):
            row = next(l for l in throughput.splitlines() if "| %s |" % tag in l)
            self.assertEqual(row.split("|")[-2].strip(), "", row)
        self.assertIn("delay/idle/direct", md)
        self.assertIn("Idle p50", md)
        self.assertIn("Loaded p50", md)
        run.sanitize(md, "md")
        js = json.dumps({"meta": meta, "raw": rows, "delay": delay_rows}, sort_keys=True)
        run.sanitize(js, "json")
        for bad in ("address 100.64.0.9", "host " + run.socket.gethostname(), "tail-scale.ts.net",
                    "tskey-auth-secret", "delay/idle/direct p99 1.0 100.64.0.9"):
            with self.assertRaises(run.BenchError):
                run.sanitize(bad, "test")

    def test_history_row_and_append(self):
        meta = {"date": "2026-01-01 00:00:00 UTC", "git_commit": "abc123"}
        raw = [{"path": "direct", "op": "up", "pair": "blood/blood", "warmup": False, "mbps": 90.0,
                "sender_cpu_s_per_gb": 9.0, "receiver_cpu_s_per_gb": 8.0,
                "server_idle_rss_bytes": 1000, "client_idle_rss_bytes": 2000},
               {"path": "direct", "op": "up", "pair": "go/blood", "warmup": False, "mbps": 70.0},
               {"path": "direct", "op": "up", "pair": "blood/go", "warmup": False, "mbps": 75.0},
               {"path": "direct", "op": "down", "pair": "blood/blood", "warmup": False, "mbps": 95.0}]
        delay_rows = [{"case": "idle/direct", "pair": "blood/blood", "p50_us": 110.0, "p99_us": 190.0}]
        row = run.history_row(meta, raw, delay_rows, "note, with comma")
        self.assertIn("abc123", row)
        self.assertIn("9.000", row)
        self.assertIn("110.0", row)
        self.assertIn("\"note, with comma\"", row)
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "history.csv")
            run.append_history(path, row)
            run.append_history(path, row)
            with open(path) as f:
                lines = f.read().splitlines()
            self.assertEqual(len(lines), 3)
            self.assertTrue(lines[1].startswith("2026-01-01 00:00:00 UTC,abc123,"))


    def test_relayed_bytes_proof(self):
        self.assertIsNone(run.relayed_problem("relay", 50_000_000, 50_000_000))
        self.assertIsNone(run.relayed_problem("relay", 60_000_000, 50_000_000))
        self.assertIn("DERP carried", run.relayed_problem("relay", 49_999_999, 50_000_000))
        self.assertIsNone(run.relayed_problem("direct", 0, 50_000_000))
        self.assertIsNone(run.relayed_problem("direct", 2_500_000, 50_000_000))
        self.assertIn(">5%", run.relayed_problem("direct", 2_500_001, 50_000_000))
        self.assertIn(">5%", run.relayed_problem("direct", 50_000_000, 50_000_000))

    def test_failed_run_keeps_case_name(self):
        failures = []; ticks = []
        class P:
            def tick(self, label, pair, msg, ok=True):
                ticks.append((label, pair, msg, ok))
        def boom():
            raise run.BenchError("tsnet/up/direct/go/go: boom")
        rec = run._try_run(boom, "tsnet/up/direct", "go/go", failures, P(), lambda r: "")
        self.assertIsNone(rec)
        self.assertEqual(failures[0]["case"], "tsnet/up/direct")
        self.assertEqual(failures[0]["pair"], "go/go")
        self.assertIn("boom", failures[0]["error"])
        self.assertIn("FAILED", ticks[0][2])


if __name__ == "__main__":
    unittest.main()
