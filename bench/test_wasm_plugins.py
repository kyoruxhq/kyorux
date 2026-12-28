import importlib
import unittest

bench = importlib.import_module("wasm-plugins")


class PluginBench(unittest.TestCase):
    def test_twin_changes_only_implementation(self):
        for prefix in ("", "chain-"):
            native = bench.config(prefix + "native")
            folder = bench.config(prefix + "folder")
            plugins = native["services"][0]["routes"][-1]["plugins"]
            if prefix:
                self.assertEqual(plugins[0]["name"], "key-auth")
            self.assertEqual(plugins[-1]["name"], "bench-header-auth")
            plugins[-1]["name"] = "header-auth"
            self.assertEqual(native, folder)

    def test_budget_uses_medians_and_reports_each_round(self):
        samples = [dict(round=i, variant=label, rps=rate, idle_mib=20, rss_mib=rss, p99_ms=2)
                   for label, rates, rss in [("native", [10, 100, 101], 31),
                                             ("folder", [95, 96, 200], 41)]
                   for i, rate in enumerate(rates, 1)]
        summary = bench.summarize(samples)
        self.assertAlmostEqual(summary["folder"]["loss_pct"], 4)
        self.assertEqual(summary["folder"]["extra_mib"], 10)
        output = bench.markdown(samples, summary)
        for sample in samples:
            self.assertIn(f"| {sample['round']} | {sample['variant']} |", output)


if __name__ == "__main__":
    unittest.main()
