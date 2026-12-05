"""The common scope drop-folder: directory resolution, name lookup across
extensions, and the console `scopes` / `scope import <name>` / `engagement new`
loading a scope by bare name from the folder."""
from __future__ import annotations

from erebus.core.framework import Framework
from erebus.lib import scopes


def _folder(monkeypatch, tmp_path):
    monkeypatch.setenv("EREBUS_SCOPES", str(tmp_path))
    return tmp_path


# --- lib -------------------------------------------------------------------

def test_scopes_dir_env_and_default(monkeypatch, tmp_path):
    monkeypatch.setenv("EREBUS_SCOPES", str(tmp_path / "s"))
    assert scopes.scopes_dir() == tmp_path / "s"
    monkeypatch.delenv("EREBUS_SCOPES")
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path / "home"))
    assert scopes.scopes_dir() == tmp_path / "home" / "scopes"


def test_list_scopes_filters_and_sorts(monkeypatch, tmp_path):
    d = _folder(monkeypatch, tmp_path)
    (d / "beta.csv").write_text("x")
    (d / "alpha.json").write_text("x")
    (d / "notes.md").write_text("x")          # not a scope extension -> excluded
    (d / "list.txt").write_text("x")
    names = [p.name for p in scopes.list_scopes()]
    assert names == ["alpha.json", "beta.csv", "list.txt"]


def test_resolve_by_name_extension_and_stem(monkeypatch, tmp_path):
    d = _folder(monkeypatch, tmp_path)
    (d / "deriv.csv").write_text("x")
    assert scopes.resolve("deriv.csv").name == "deriv.csv"   # exact
    assert scopes.resolve("deriv").name == "deriv.csv"       # name + ext
    assert scopes.resolve("DERIV").name == "deriv.csv"       # case-insensitive stem
    assert scopes.resolve("nope") is None


def test_resolve_explicit_path_wins(monkeypatch, tmp_path):
    _folder(monkeypatch, tmp_path / "drop")
    other = tmp_path / "elsewhere.csv"
    other.write_text("x")
    assert scopes.resolve(str(other)) == other              # a real path is used verbatim
    assert scopes.resolve(str(tmp_path / "missing.csv")) is None


def test_ensure_dir_creates(monkeypatch, tmp_path):
    monkeypatch.setenv("EREBUS_SCOPES", str(tmp_path / "made"))
    d = scopes.ensure_dir()
    assert d.is_dir()


# --- console ---------------------------------------------------------------

_H1_CSV = ("identifier,asset_type,eligible_for_submission\n"
           "*.deriv.com,WILDCARD,true\n"
           "ads.deriv.com,URL,false\n")


def _console(fw):
    from erebus.console import EreConsole
    return EreConsole(framework=fw, banner=False)


def test_console_scopes_lists_folder(monkeypatch, tmp_path, capsys):
    d = _folder(monkeypatch, tmp_path)
    (d / "deriv.csv").write_text(_H1_CSV)
    con = _console(Framework())
    con.do_scopes("")
    out = capsys.readouterr().out
    assert "deriv" in out and str(d) in out


def test_console_scope_import_by_name(monkeypatch, tmp_path, capsys):
    d = _folder(monkeypatch, tmp_path)
    (d / "deriv.csv").write_text(_H1_CSV)
    fw = Framework()
    con = _console(fw)
    con.do_scope("import deriv")              # bare name -> resolved from the folder
    assert "imported" in capsys.readouterr().out
    rules = fw.scope.show()
    assert "*.deriv.com" in rules
    assert any(r == "!ads.deriv.com" or r.lstrip("!") == "ads.deriv.com" for r in rules)


def test_console_scope_import_unknown_name(monkeypatch, tmp_path, capsys):
    _folder(monkeypatch, tmp_path)
    con = _console(Framework())
    con.do_scope("import ghost")
    assert "no scope 'ghost'" in capsys.readouterr().out


def test_console_engagement_new_by_name(monkeypatch, tmp_path, capsys):
    d = _folder(monkeypatch, tmp_path)
    monkeypatch.setenv("EREBUS_NOTES", str(tmp_path / "notes.md"))
    (d / "deriv.csv").write_text(_H1_CSV)
    fw = Framework()
    con = _console(fw)
    con.do_engagement("new hackerone Deriv deriv")   # scope by bare name
    out = capsys.readouterr().out
    assert "engagement #" in out and "*.deriv.com" in out
    assert fw.current_op() is not None
