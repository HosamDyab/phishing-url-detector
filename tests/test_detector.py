import io
import json

import pytest

from phishing_detector.cli import main
from phishing_detector.features import FEATURES, extract, split_url
from phishing_detector.model import Model, default_model


def test_split_url():
    assert split_url("https://a.example/x/y/login.php?u=1") == (
        "a.example/x/y/login.php?u=1", "a.example", "/x/y/", "login.php", "u=1")


def test_features():
    f = extract("http://192.0.2.7/bank/secure-login/index.php?user=a@b.example&id=2")
    assert f["domain_in_ip"] == 1 and f["qty_params"] == 2 and f["email_in_url"] == 1
    assert f["file_length"] == len("index.php") and f["qty_hyphen_directory"] == 1
    assert list(f) == FEATURES


def test_scheme_does_not_change_the_features():
    assert extract("https://example.com/a") == extract("example.com/a")


def test_no_host():
    with pytest.raises(ValueError):
        extract("http:///path")


def test_tree_walk_and_explanation():
    model = Model({"features": ["a", "b"], "bias": 0.0, "threshold": 0.5,
                   "trees": [[[1, 3.0, 1, 2, 0.0], [-1, 0, -1, -1, -2.0], [-1, 0, -1, -1, 2.0]]]})
    score, why = model.explain([0, 5])
    assert score == pytest.approx(0.8808, abs=1e-4)
    assert why == {"a": 0.0, "b": 2.0}


@pytest.mark.parametrize("url, phishing", [
    ("wikipedia.org", False),
    ("http://203.0.113.9/~user/paypal.com/webscr/login/update/account.php?cmd=_login&id=88123", True),
])
def test_shipped_model_on_clear_cases(url, phishing):
    assert default_model().predict(url).phishing is phishing


def test_cli_reads_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("wikipedia.org\n\n"))
    assert main(["--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["url"] == "wikipedia.org"
