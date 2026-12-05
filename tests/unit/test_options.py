import pytest

from erebus.core.options import DataStore, OptionError, OptionSpec


def test_kinds_ok():
    assert OptionSpec("P", kind="port").validate("80") == 80
    assert OptionSpec("B", kind="bool").validate("yes") is True
    assert OptionSpec("B", kind="bool").validate("off") is False
    assert OptionSpec("I", kind="ip").validate("10.0.0.1") == "10.0.0.1"
    assert OptionSpec("C", kind="cidr").validate("10.0.0.0/24") == "10.0.0.0/24"
    assert OptionSpec("F", kind="float").validate("1.5") == 1.5


def test_cidr_accepts_ip_cidr_and_hostname():
    c = OptionSpec("RHOSTS", kind="cidr")
    assert c.validate("1.2.3.4") == "1.2.3.4"
    assert c.validate("10.0.0.0/24") == "10.0.0.0/24"
    assert c.validate("portal.arc.io") == "portal.arc.io"   # Cloudflare-fronted target
    assert c.validate(" portal.arc.io ") == "portal.arc.io"  # trimmed
    assert c.validate("localhost") == "localhost"


def test_cidr_still_rejects_garbage():
    c = OptionSpec("RHOSTS", kind="cidr")
    for bad in ("", "   ", "a/b/c", "http://x.com", "bad*host", "x..y"):
        with pytest.raises(OptionError):
            c.validate(bad)


def test_cidr_accepts_a_list_of_targets():
    # the real engagement gap: paste a comma/space-separated list of auth hosts
    c = OptionSpec("RHOSTS", kind="cidr")
    # commas, with or without surrounding whitespace, normalise to a single space-separated list
    assert c.validate("id.corporatetools.com,login.corporatetools.com") == \
        "id.corporatetools.com login.corporatetools.com"
    assert c.validate("  a.example.com ,  b.example.com ,c.example.com ") == \
        "a.example.com b.example.com c.example.com"
    # mixed ip / cidr / hostname in one list, whitespace-separated, all kept
    assert c.validate("10.0.0.0/24 1.2.3.4 host.example.com") == \
        "10.0.0.0/24 1.2.3.4 host.example.com"


def test_cidr_rejects_a_list_if_any_element_is_garbage():
    # one bad element poisons the whole list — no partial acceptance
    c = OptionSpec("RHOSTS", kind="cidr")
    with pytest.raises(OptionError):
        c.validate("good.example.com, http://evil.com")


def test_file_kind_expands_tilde_and_vars(monkeypatch):
    import os

    home = os.path.expanduser("~")
    assert OptionSpec("F", kind="file").validate("~/Downloads/x.har") == f"{home}/Downloads/x.har"
    monkeypatch.setenv("EREBUS_TMP", "/tmp/erebus")
    assert OptionSpec("F", kind="file").validate("$EREBUS_TMP/y.har") == "/tmp/erebus/y.har"
    assert OptionSpec("F", kind="file").validate("/abs/path.har") == "/abs/path.har"


def test_kinds_reject():
    with pytest.raises(OptionError):
        OptionSpec("P", kind="port").validate("70000")
    with pytest.raises(OptionError):
        OptionSpec("I", kind="ip").validate("not-an-ip")
    with pytest.raises(OptionError):
        OptionSpec("E", kind="enum", choices=["a", "b"]).validate("c")


def test_http_probe_accepts_hostname_rhosts():
    # the exact failure from a real engagement: a web scanner must take a hostname
    from erebus.core.framework import Framework
    m = Framework().use("auxiliary/scanner/http_probe")
    m.set_option("RHOSTS", "portal.arc.io")       # must not raise
    assert m.datastore.get("RHOSTS") == "portal.arc.io"


def test_datastore_required():
    ds = DataStore()
    specs = [OptionSpec("RHOSTS", required=True)]
    assert ds.missing_required(specs) == ["RHOSTS"]
    ds.set("rhosts", "10.0.0.1")
    assert ds.missing_required(specs) == []
    assert ds.get("RHOSTS") == "10.0.0.1"
