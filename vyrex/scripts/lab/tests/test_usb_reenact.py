import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import usb_reenact as U  # noqa: E402


def run(states, want, limit=5):
    t = {"n": 0}

    def fetch():
        return states[min(t["n"], len(states) - 1)]
    return U.watch(fetch, states[0], want, limit, 1, lambda: t["n"], lambda s: t.__setitem__("n", t["n"] + 1))


def test_a_new_finding_and_an_old_one_seen_again_both_count():
    assert run([{}, {}, {1: ("dev.usb_storage", "b")}], {"dev.usb_storage"}) == (2, [])
    assert run([{1: ("dev.usb_storage", "a")}, {1: ("dev.usb_storage", "b")}], {"dev.usb_storage"})[0] == 1


def test_the_wrong_finding_does_not_count():
    assert run([{}, {1: ("dev.new_keyboard", "b")}], {"dev.usb_storage"}) == (None, ["dev.new_keyboard"])
