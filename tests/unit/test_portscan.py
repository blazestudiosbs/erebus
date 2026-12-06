import socket
import threading

import pytest

from erebus.core.framework import Framework
from erebus.core.scope import ScopeError
from erebus.modules.auxiliary.scanner.portscan import expand_hosts


def _listener() -> socket.socket:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    return s


def test_portscan_finds_open_port():
    srv = _listener()
    port = srv.getsockname()[1]

    def accept_once():
        try:
            srv.settimeout(3)
            conn, _ = srv.accept()
            conn.close()
        except OSError:
            pass

    threading.Thread(target=accept_once, daemon=True).start()

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    m = fw.use("auxiliary/scanner/portscan")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORTS", str(port))
    fw.run(m, background=False)

    ports = [r["port"] for r in fw.store.services()]
    assert port in ports
    srv.close()


def test_scope_blocks_out_of_scope_run():
    fw = Framework()
    fw.scope.allow("10.0.0.0/24")
    m = fw.use("auxiliary/scanner/portscan")
    m.set_option("RHOSTS", "8.8.8.8")
    m.set_option("PORTS", "80")
    with pytest.raises(ScopeError):
        fw.run(m, background=False)


def test_expand_hosts_single_and_cidr():
    assert expand_hosts("1.2.3.4") == ["1.2.3.4"]
    assert expand_hosts("host.example.com") == ["host.example.com"]
    assert expand_hosts("10.0.0.0/30") == ["10.0.0.1", "10.0.0.2"]


def test_expand_hosts_splits_and_dedupes_a_list():
    # the real-engagement case: a comma/space-separated list of auth hosts
    got = expand_hosts("id.corporatetools.com, login.corporatetools.com sso.corporatetools.com")
    assert got == ["id.corporatetools.com", "login.corporatetools.com", "sso.corporatetools.com"]
    # a CIDR mixed in is expanded, and duplicates are dropped preserving first-seen order
    mixed = expand_hosts("a.example.com, 10.0.0.0/30, a.example.com, 10.0.0.1")
    assert mixed == ["a.example.com", "10.0.0.1", "10.0.0.2"]


def test_each_host_in_a_list_is_scope_gated_independently():
    # one in-scope host must not smuggle an out-of-scope sibling past the gate
    fw = Framework()
    fw.scope.allow("id.corporatetools.com")        # only this one is allowed
    m = fw.use("auxiliary/scanner/portscan")
    m.set_option("RHOSTS", "id.corporatetools.com,evil.example.com")
    m.set_option("PORTS", "80")
    with pytest.raises(ScopeError):
        fw.run(m, background=False)
