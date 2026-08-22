import time

from apollo.detect.baseline import (
    Baseline,
    Observation,
    boolean_signal,
    match_dbms_error,
    normalize_body,
    reflected,
    time_signal,
)


def test_normalize_removes_volatile_content():
    a = normalize_body("Price: 123 USD\nid=456")
    b = normalize_body("Price: 999 USD\nid=789")
    assert a == b


def test_reflected_exact_marker_only():
    body = "<div>apxmabc12345</div>"
    assert reflected(body, "apxmabc12345")
    assert not reflected(body, "apxmabc99999")


def test_boolean_signal_true_pair():
    base = Baseline(norm_lengths=[1000, 1000], latencies=[0.1, 0.1])
    t = Observation(status=200, body="A" * 1400, elapsed=0.1)
    f = Observation(status=200, body="A" * 900, elapsed=0.1)
    assert boolean_signal(t, f, base) is True


def test_boolean_signal_noise_not_flagged():
    base = Baseline(norm_lengths=[1000, 1000], latencies=[0.1, 0.1])
    t = Observation(status=200, body="A" * 1010, elapsed=0.1)
    f = Observation(status=200, body="A" * 995, elapsed=0.1)
    assert boolean_signal(t, f, base) is False


def test_time_signal_against_baseline():
    base = Baseline(latencies=[0.10, 0.11, 0.12], norm_lengths=[100])
    slow = Observation(status=200, body="A", elapsed=0.10 + 4.0)
    assert time_signal(slow, base, expected_delay=4.0) is True


def test_time_signal_ignores_network_blip():
    base = Baseline(latencies=[0.10, 0.12, 0.60], norm_lengths=[100])  # jittery host
    obs = Observation(status=200, body="A", elapsed=0.7)
    assert time_signal(obs, base, expected_delay=0.5) is False


def test_dbms_error_precision_mysql():
    assert match_dbms_error("You have an error in your SQL syntax near...") == "MySQL"


def test_dbms_error_no_generic_word_matches():
    assert match_dbms_error("Sorry, we ran into a database problem") is None
    assert match_dbms_error("welcome to our site, latest news and testing page") is None


def test_old_shahin_bug_reproduced_and_fixed():
    """The old tool required duration > TIMEOUT(100)+5 — impossible with a 7s sleep.

    Apollo's oracle must confirm an honest 4s sleep over a ~0.1s baseline.
    """
    base = Baseline(latencies=[0.08, 0.09, 0.10], norm_lengths=[50])
    obs = Observation(status=200, body="x", elapsed=0.10 + 4.05)
    assert time_signal(obs, base, 4.0) is True
