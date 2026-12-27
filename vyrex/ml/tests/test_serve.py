"""What the scoring service starts by itself, and when. Pure: no database, no model."""
import serve

CFG = {"interval": 180, "labels": 10, "predict_h": 24}
NOW = 1_000_000.0


def world(**kw):
    return {"findings": 5, "unscored": 0, "waiting": None, "labels": lambda since: 0, "unpredicted": None, "cves": 0, "context": 0} | kw


def due(w, last=None, model=NOW - 60, now=NOW):
    return serve.due(w, now, {"score": now - 10, "exploit-predict": now - 10} | (last or {}), model, CFG)


def test_nothing_to_do():
    assert due(world(findings=0)) is None
    assert due(world()) is None


def test_no_model_trains_first_and_a_failed_training_is_not_repeated_at_once():
    assert due(world(), model=None) == "train"
    assert due(world(), {"train": NOW - 60}, model=None) is None


def test_a_new_finding_is_scored_at_the_next_look():
    assert due(world(unscored=1, waiting="a"), {"score_took": 3}) == "score"
    assert due(world(unscored=1, waiting="a"), {"score_took": 9}) is None              # a slow pass is not started back to back
    assert due(world(unscored=1, waiting="a"), {"score_took": 3, "stuck": "a"}) is None  # the last pass could not score this one
    assert due(world(unscored=2, waiting="b"), {"score_took": 3, "stuck": "a"}) == "score"


def test_a_machine_whose_worth_changed_is_scored_at_once_and_everything_every_interval():
    assert due(world(context=NOW - 5)) == "score"
    assert due(world(context=NOW - 50)) is None
    assert due(world(), {"score": NOW - 180}) == "score"


def test_labels_retrain_the_model_at_most_every_six_hours():
    w = world(labels=lambda since: 10)
    assert due(w, model=NOW - 7 * 3600) == "train"
    assert due(w, model=NOW - 3600) is None
    assert due(world(labels=lambda since: 9), model=NOW - 7 * 3600) is None


def test_a_new_cve_gets_a_forecast_within_a_minute_and_an_unknown_one_is_not_asked_for_all_day():
    w = world(cves=3, unpredicted="x")
    assert due(w, {"exploit-predict": NOW - 60}) == "exploit-predict"
    assert due(w, {"exploit-predict": NOW - 60, "unpredictable": "x"}) is None
    assert due(w, {"exploit-predict": NOW - 3600, "unpredictable": "x"}) == "exploit-predict"
    assert due(world(cves=3), {"exploit-predict": NOW - 3600}) is None
    assert due(world(cves=3), {"exploit-predict": NOW - 86400}) == "exploit-predict"


def test_a_new_site_is_not_asked_for_columns_it_does_not_have_yet():
    asked = []

    class Pg:
        def __init__(self, *there): self.there = [{"t": t, "c": c} for t, c in there]
        def execute(self, sql, args=()):
            asked.append(sql)
            rows = self.there if "information_schema" in sql else [{"n": 7}]
            return type("Rows", (), {"fetchall": lambda _: rows, "fetchone": lambda _: rows[0]})()
    w = serve.look(Pg())
    assert (w["findings"], w["unscored"], w["unpredicted"], w["cves"], w["context"], w["labels"](0)) == (0, 0, 0, 0, 0, 0) and len(asked) == 1
    w = serve.look(Pg(("findings", "id"), ("findings", "cve_id")))
    assert (w["findings"], w["cves"], w["unscored"], w["unpredicted"]) == (7, 7, 0, 0)
    w = serve.look(Pg(("findings", "id"), ("findings", "cve_id"), ("findings", "risk_score"), ("findings", "exploit_pred_at"),
                      ("assets", "context_changed_at"), ("analyst_feedback", "label_priority")))
    assert (w["unscored"], w["unpredicted"], w["context"], w["labels"](0)) == (7, 7, 7, 7)
