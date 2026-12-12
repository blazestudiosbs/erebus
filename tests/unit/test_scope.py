import pytest

from erebus.core.scope import Scope, ScopeError


def test_allow_and_deny():
    s = Scope(allow=["10.0.0.0/24"])
    s.check(["10.0.0.5"])  # no raise
    with pytest.raises(ScopeError):
        s.check(["8.8.8.8"])


def test_empty_is_deny_all():
    s = Scope()
    assert s.enabled is True
    with pytest.raises(ScopeError):
        s.check(["10.0.0.5"])


def test_cidr_target_must_be_subnet():
    s = Scope(allow=["10.0.0.0/8"])
    s.check(["10.1.2.0/24"])  # no raise
    with pytest.raises(ScopeError):
        s.check(["172.16.0.0/24"])


def test_hostname_allow():
    s = Scope(allow=["lab.local"])
    s.check(["lab.local"])
    with pytest.raises(ScopeError):
        s.check(["evil.example"])


def test_disabled_allows_all():
    s = Scope(enabled=False)
    s.check(["8.8.8.8"])  # no raise


def test_wildcard_matches_subdomains():
    sc = Scope()
    sc.load_text("caporia.co\n*.caporia.co\n")
    for host in ("caporia.co", "www.caporia.co", "api.caporia.co", "a.b.caporia.co"):
        sc.check([host])  # no raise
    for host in ("caporia.co.evil.com", "notcaporia.co", "example.com"):
        with pytest.raises(ScopeError):
            sc.check([host])


def test_wildcard_shown_and_cleared():
    sc = Scope(allow=["*.caporia.co"])
    assert "*.caporia.co" in sc.show()
    sc.clear()
    assert sc.show() == []
    with pytest.raises(ScopeError):
        sc.check(["www.caporia.co"])


def test_deny_overrides_allow_wildcard():
    sc = Scope(allow=["*.example.com"], deny=["legacy.example.com"])
    sc.check(["api.example.com"])                 # allowed by the wildcard
    with pytest.raises(ScopeError):
        sc.check(["legacy.example.com"])          # excluded despite the wildcard


def test_deny_cidr_carveout():
    sc = Scope(allow=["10.0.0.0/8"], deny=["10.1.2.0/24"])
    sc.check(["10.9.9.9"])
    with pytest.raises(ScopeError):
        sc.check(["10.1.2.50"])


def test_bang_prefix_in_scope_file_is_exclusion():
    sc = Scope()
    sc.load_text("*.example.com\n!internal.example.com\n")
    sc.check(["www.example.com"])
    with pytest.raises(ScopeError):
        sc.check(["internal.example.com"])


def test_show_includes_exclusions():
    sc = Scope(allow=["*.example.com"], deny=["legacy.example.com"])
    shown = sc.show()
    assert "*.example.com" in shown and "!legacy.example.com" in shown


def test_classify_matches_the_gate():
    s = Scope(allow=["*.example.com", "203.0.113.0/24"], deny=["legacy.example.com"])
    assert s.classify("api.example.com") == "in"
    assert s.classify("example.com") == "in"          # apex via the wildcard
    assert s.classify("203.0.113.9") == "in"
    assert s.classify("legacy.example.com") == "excluded"   # deny beats allow
    assert s.classify("other.org") == "out"
    assert s.classify("") == "out"


def test_classify_off_when_disabled():
    s = Scope(allow=["*.example.com"], enabled=False)
    assert s.classify("anything.org") == "off"
    assert s.classify("api.example.com") == "off"


def test_glob_exclusion_is_enforced():
    # a HackerOne-style "*test*"/"*api-v3*" exclusion must block hosts the broad
    # "*.acme.com" allow would otherwise permit (regression: these were ignored,
    # so excluded hosts fell through the wildcard allow).
    s = Scope(allow=["*.acme.com"], deny=["*test*.acme.com", "*api-v3*.acme.com"])
    assert s.classify("api.acme.com") == "in"
    assert s.classify("test.acme.com") == "excluded"
    assert s.classify("foo-test.acme.com") == "excluded"
    assert s.classify("api-v3.acme.com") == "excluded"
    import pytest
    with pytest.raises(ScopeError):
        s.check(["foo-test.acme.com"])


def test_explicit_host_beats_wildcard_exclusion():
    # a program's explicit in-scope exception to a broad exclusion is honoured
    # (most-specific wins), while the exclusion still blocks everything else.
    s = Scope(allow=["*.acme.com", "tokenizertest.acme.com"], deny=["*test*.acme.com"])
    assert s.classify("tokenizertest.acme.com") == "in"     # explicit allow wins
    assert s.classify("other-test.acme.com") == "excluded"  # still excluded


def test_exact_deny_still_wins_outright():
    s = Scope(allow=["*.acme.com", "legacy.acme.com"], deny=["legacy.acme.com"])
    assert s.classify("legacy.acme.com") == "excluded"      # explicit deny beats explicit allow


def test_wildcard_tld_glob():
    s = Scope(allow=["*.acme.com"], deny=["*api-v3*.acme.*"])
    assert s.classify("api-v3.acme.com") == "excluded"
    assert s.classify("foo-api-v3-bar.acme.com") == "excluded"


def test_glob_rules_appear_in_show():
    s = Scope(allow=["*.acme.com"], deny=["*test*.acme.com"])
    rules = s.show()
    assert "*.acme.com" in rules and "!*test*.acme.com" in rules


# --- following a program's scope as it updates: diff / sync -----------------

def test_diff_reports_added_and_removed():
    # program started as *.acme.com + a legacy host; the updated export drops the
    # legacy host, adds a new app host, and newly excludes a staging carve-out.
    s = Scope(allow=["*.acme.com", "legacy.acme.com"])
    d = s.diff(["*.acme.com", "app.acme.com"], ["staging.acme.com"])
    assert d.allow_added == ["app.acme.com"]
    assert d.allow_removed == ["legacy.acme.com"]
    assert d.deny_added == ["staging.acme.com"]
    assert d.deny_removed == []
    assert not d.empty()


def test_diff_does_not_mutate():
    s = Scope(allow=["*.acme.com", "legacy.acme.com"])
    before = sorted(s.show())
    s.diff(["app.acme.com"], [])          # preview only
    assert sorted(s.show()) == before     # gate untouched


def test_sync_drops_hosts_no_longer_in_scope():
    # the core safety property: a host the program removed stops being testable.
    s = Scope(allow=["*.acme.com", "legacy.acme.com"])
    assert s.classify("legacy.acme.com") == "in"
    s.sync(["*.acme.com", "app.acme.com"], [])
    assert s.classify("app.acme.com") == "in"        # new host usable
    assert s.classify("legacy.acme.com") == "in"     # still under *.acme.com
    # a host that was its own rule and is gone, and not covered by a wildcard, is out
    s2 = Scope(allow=["old.example.com", "keep.example.com"])
    s2.sync(["keep.example.com"], [])
    assert s2.classify("keep.example.com") == "in"
    assert s2.classify("old.example.com") == "out"
    with pytest.raises(ScopeError):
        s2.check(["old.example.com"])


def test_sync_adds_and_removes_exclusions():
    s = Scope(allow=["*.acme.com"], deny=["old-staging.acme.com"])
    d = s.sync(["*.acme.com"], ["new-staging.acme.com"])
    assert d.deny_added == ["new-staging.acme.com"]
    assert d.deny_removed == ["old-staging.acme.com"]
    assert s.classify("new-staging.acme.com") == "excluded"
    assert s.classify("old-staging.acme.com") == "in"   # un-excluded, back under wildcard


def test_sync_is_idempotent_and_reports_empty_diff():
    s = Scope(allow=["*.acme.com", "app.acme.com"], deny=["staging.acme.com"])
    d = s.sync(["*.acme.com", "app.acme.com"], ["staging.acme.com"])
    assert d.empty()
    assert sorted(s.show()) == sorted(
        Scope(allow=["*.acme.com", "app.acme.com"], deny=["staging.acme.com"]).show())


def test_sync_preserves_enabled_flag():
    s = Scope(allow=["a.com"], enabled=False)
    s.sync(["b.com"], [])
    assert s.enabled is False                 # sync never flips the gate on/off
    assert s.classify("b.com") == "off"       # (gate disabled -> everything off)
