"""The price of the air gap (ml/staleness.py): what a stale site can and cannot see."""
from __future__ import annotations

import gzip
import pathlib
import sys
from datetime import timedelta

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import staleness as ST  # noqa: E402
from test_exploit_model import T, _world, t  # noqa: E402


def test_positives_the_site_cannot_see_count_as_misses():
    y = np.array([1.0, 0, 0, 0] + [0] * 96)
    s = np.linspace(1, 0, 100)
    assert ST.stale_recall(y, s, 1, 0.01) == 1.0
    assert ST.stale_recall(y, s, 2, 0.01) == 0.5, "a second, invisible positive is a miss"
    assert ST.stale_recall(np.zeros(100), s, 3, 0.01) == 0.0
    assert ST.stale_recall(y, s, 0, 0.01) is None


def _epss(tmp, day, rows="CVE-A,0.1,0.5\n"):
    (tmp / f"epss_scores-{day.isoformat()}.csv.gz").write_bytes(gzip.compress(("cve,epss,percentile\n" + rows).encode()))


def test_a_stale_site_misses_new_cves_and_does_not_know_recent_kev(tmp_path):
    S = _world(tmp_path)
    # D was published 50 days before T and is exploited after T: make it a positive
    S["kev_day"][3] = t + 40
    lag = 60                                    # the site's update predates D's publication
    s = T - timedelta(days=lag)
    for d in (s, s - timedelta(days=30)):
        _epss(tmp_path, d)
    X, rows, y_site, n_pos, known_not_here = ST.site_view(S, T, lag, tmp_path)
    ids = [S["ids"][r] for r in rows]
    assert "CVE-D" not in ids, "published after the site's last update: invisible"
    assert n_pos == 2 and int(y_site.sum()) == 1, "A visible, D invisible"
    assert "CVE-C" in ids, "C entered KEV 10 days before T: the stale site still ranks it"
    assert known_not_here == 1
    X0, rows0, y0, n0, k0 = ST.site_view(S, T, 0, tmp_path)
    assert int(y0.sum()) == n0 == 2 and k0 == 0, "L = 0 is the ordinary evaluation"
