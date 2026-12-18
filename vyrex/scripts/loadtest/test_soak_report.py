"""soak_report.py on synthetic soaks (standard library only):
    python3 -m unittest scripts/loadtest/test_soak_report.py
"""
import importlib.util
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

    def test_one_lost_event_fails(self):
        s = R.summarise(soak(120, lost=lambda i: 1 if i == 77 else 0))
        self.assertEqual(s["lost"], 1)
        self.assertFalse(s["fit"]["zero_lost"])

    def test_too_short_is_not_measurable(self):
        s = R.summarise(soak(58))
        self.assertIsNone(s["fit"]["memory_growth_le_10pct"])
        self.assertIn("not measurable", R.markdown(s))


if __name__ == "__main__":
    unittest.main()
