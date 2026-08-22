import pytest

from apollo.core.scope import (
    Scope,
    ScopeViolation,
    UnsafeTargetError,
    validate_target_url,
    validate_tool_target,
)


def test_exact_host_scope():
    s = Scope.from_strings(["example.com"])
    assert s.check("https://example.com/x")
    assert not s.check("https://evil.com/")
    assert not s.check("https://sub.example.com/")


def test_wildcard_scope():
    s = Scope.from_strings(["*.example.com"])
    assert s.check("https://a.example.com/")
    assert s.check("http://deep.b.example.com:8080/x")
    assert not s.check("https://example.com/")  # apex not covered by wildcard
    assert not s.check("https://badexample.com/")


def test_target_added_to_scope():
    s = Scope.from_strings([])
    s.add_target("https://target.example")
    assert s.check("https://target.example/path")


def test_scheme_must_be_http():
    s = Scope.from_strings(["example.com"])
    assert not s.check("file:///etc/passwd")


def test_protected_hosts_refused():
    s = Scope.from_strings(["169.254.169.254"])
    assert not s.check("http://169.254.169.254/latest/meta-data/")
    s.allow_protected_hosts = True
    assert s.check("http://169.254.169.254/latest/meta-data/")


def test_enforce_raises():
    s = Scope.from_strings(["example.com"])
    with pytest.raises(ScopeViolation):
        s.enforce("https://evil.com/")


@pytest.mark.parametrize(
    "bad",
    ["-oG/etc/cron.d/pwn", "https://-iL//etc/passwd", "", "not a host!", "..", "-h"],
)
def test_unsafe_tool_targets_rejected(bad):
    with pytest.raises((UnsafeTargetError, ValueError)):
        validate_tool_target(bad)


def test_valid_tool_target():
    assert validate_tool_target("https://scan.example.com") == "scan.example.com"
    assert validate_tool_target("http://192.168.1.10:8080") == "192.168.1.10"


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("example.com", "https://example.com"),
        ("http://x.example/", "http://x.example/"),
    ],
)
def test_validate_target_url(raw, expected):
    assert validate_target_url(raw) == expected
