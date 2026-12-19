"""soak_report.py on synthetic soaks (standard library only):
    python3 -m unittest scripts/loadtest/test_soak_report.py
"""
import importlib.util
import os
import pathlib
import unittest

_spec = importlib.util.spec_from_file_location("soak_report", pathlib.Path(__file__).with_name("soak_report.py"))
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)


def soak(minutes, mem=lambda i: {"nats": 100.0, "edge": 10.0}, lost=lambda i: 0):
    return [{"target_rate": 500.0, "sent": 30000, "accepted": 30000, "stored": 30000 - lost(i),
             "lost": lost(i), "rejected": 0, "request_errors": 0, "achieved_rate": 500.0,
             "e2e_p95_ms": 130.0, "e2e_p99_ms": 200.0, "e2e_max_ms": 300.0, "memory_mb": mem(i)}
            for i in range(minutes)]


class SoakReport(unittest.TestCase):
    def test_flat_memory_and_no_loss_meet_the_fit(self):
        s = R.summarise(soak(120))
        self.assertEqual(s["memory_total"]["growth"], 0.0)
        self.assertEqual(s["fit"], {"zero_lost": True, "memory_growth_le_10pct": True,
                                    "p95_le_1s_every_minute": True})
        self.assertEqual([h["minutes"] for h in s["hours"]], [60, 60])

    def test_warm_up_climb_is_excluded(self):
        # the NATS cache fills during the first 30 minutes, then holds
        s = R.summarise(soak(120, mem=lambda i: {"nats": 50.0 + min(i, 25) * 4, "edge": 10.0}))
        self.assertTrue(s["fit"]["memory_growth_le_10pct"])
        self.assertGreater(s["memory"]["nats"]["naive_last10_mb"], s["memory"]["nats"]["naive_first10_mb"] * 2)

    def test_growth_after_the_baseline_fails(self):
        s = R.summarise(soak(120, mem=lambda i: {"nats": 100.0 + (20 if i >= 90 else 0), "edge": 10.0}))
        self.assertAlmostEqual(s["memory_total"]["growth"], 20 / 110, places=3)
        self.assertFalse(s["fit"]["memory_growth_le_10pct"])

    def test_the_criterion_is_on_the_total_not_a_small_container(self):
        s = R.summarise(soak(120, mem=lambda i: {"nats": 200.0, "edge": 9.0 if i < 60 else 10.5}))
        self.assertGreater(s["memory"]["edge"]["growth"], 0.10)
        self.assertTrue(s["fit"]["memory_growth_le_10pct"])

    def test_a_missing_sample_neither_lowers_the_total_nor_shifts_the_windows(self):
        # NATS grows 20% after minute 89; one end-window minute lacks the NATS sample
        def mem(i):
            m = {"nats": 100.0 + (20 if i >= 90 else 0), "edge": 10.0}
            if i == 110:
                del m["nats"]
            return m
        s = R.summarise(soak(120, mem=mem))
        self.assertEqual(s["minutes_without_full_memory_sample"], 1)
        self.assertEqual(s["memory_total"]["end_mb"], 130.0)
        self.assertEqual(s["memory_total"]["minutes_in_windows"], [30, 29])
        self.assertFalse(s["fit"]["memory_growth_le_10pct"])
        self.assertEqual(s["hours"][1]["memory_total_mean_mb"], round((30 * 110 + 29 * 130) / 59, 1))

    def test_one_lost_event_fails(self):
        s = R.summarise(soak(120, lost=lambda i: 1 if i == 77 else 0))
        self.assertEqual(s["lost"], 1)
        self.assertFalse(s["fit"]["zero_lost"])

    def test_too_short_is_not_measurable(self):
        s = R.summarise(soak(58))
        self.assertIsNone(s["fit"]["memory_growth_le_10pct"])
        self.assertIn("not measurable", R.markdown(s))

    def test_late_events_are_not_lost_but_are_reported(self):
        rows = soak(120)
        for i, r in enumerate(rows):
            r["late"] = 9000 if i == 77 else 0
        s = R.summarise(rows)
        self.assertEqual((s["late"], s["lost"], s["recounted"]), (9000, 0, True))
        self.assertTrue(s["fit"]["zero_lost"])
        self.assertIn("| 9000 |", R.markdown(s))

    def test_a_file_without_the_recount_says_so(self):
        s = R.summarise(soak(120, lost=lambda i: 1 if i == 77 else 0))
        self.assertFalse(s["recounted"])
        self.assertIn("not recounted", R.markdown(s))


if importlib.util.find_spec("psycopg") and importlib.util.find_spec("httpx"):
    _lspec = importlib.util.spec_from_file_location("loadgen", pathlib.Path(__file__).with_name("loadgen.py"))
    G = importlib.util.module_from_spec(_lspec)
    os.environ.setdefault("LOAD_DSN", "unused")
    _lspec.loader.exec_module(G)
else:
    G = None


@unittest.skipIf(G is None, "loadgen.py needs psycopg and httpx")
class Recount(unittest.TestCase):
    ROW = {"tag": "t", "accepted": 100, "stored": 60, "lost": 40}

    def test_events_that_arrived_after_the_count_are_late(self):
        r = G.recount([dict(self.ROW)], lambda tag: 100)[0]
        self.assertEqual((r["stored"], r["late"], r["lost"]), (100, 40, 0))

    def test_events_that_never_arrive_are_lost(self):
        r = G.recount([dict(self.ROW)], lambda tag: 97, settle_s=0)[0]
        self.assertEqual((r["stored"], r["late"], r["lost"]), (97, 37, 3))

    def test_a_backlog_still_draining_is_waited_for(self):
        counts = iter([70, 90, 100])
        r = G.recount([dict(self.ROW)], lambda tag: next(counts), settle_s=5, pause_s=0)[0]
        self.assertEqual((r["late"], r["lost"]), (40, 0))


if __name__ == "__main__":
    unittest.main()
