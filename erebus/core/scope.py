"""Rules-of-Engagement gate. Checked before any module fires.

Ships ENABLED with an empty allowlist, i.e. deny-all. Disabling it is a
deliberate, logged action. A scope file is one target per line (IP, CIDR or
hostname); ``#`` starts a comment. A line that starts with ``!`` is an
**exclusion** — an explicit deny that overrides the allowlist, so a carve-out
inside an allowed range (e.g. a subdomain a program lists out of scope under an
in-scope ``*.`` wildcard) is actually blocked, not merely allowed-through.
"""
from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path


class ScopeError(PermissionError):
    """Raised when a target is not inside the authorized allowlist, or is excluded."""


@dataclass
class ScopeDiff:
    """What a :meth:`Scope.sync` / :meth:`Scope.diff` would change, as canonical
    rule strings (allow bare, deny without the leading ``!``). Lets the UI show
    exactly what a re-imported program scope adds and — the part that matters for
    staying in scope — what it *removes* before the gate is changed."""
    allow_added: list[str] = field(default_factory=list)
    allow_removed: list[str] = field(default_factory=list)
    deny_added: list[str] = field(default_factory=list)
    deny_removed: list[str] = field(default_factory=list)

    def empty(self) -> bool:
        """True when applying this diff would change nothing."""
        return not (self.allow_added or self.allow_removed
                    or self.deny_added or self.deny_removed)


class Scope:
    def __init__(self, allow: list[str] | None = None, enabled: bool = True,
                 deny: list[str] | None = None) -> None:
        self._nets: list[ipaddress._BaseNetwork] = []
        self._hosts: set[str] = set()
        self._wild: set[str] = set()        # base domains from "*.example.com" entries
        self._globs: set[str] = set()       # other glob patterns, e.g. "*test*.acme.com"
        self._deny_nets: list[ipaddress._BaseNetwork] = []
        self._deny_hosts: set[str] = set()
        self._deny_wild: set[str] = set()
        self._deny_globs: set[str] = set()
        self.enabled = enabled
        for a in allow or []:
            self.allow(a)
        for d in deny or []:
            self.deny(d)

    @staticmethod
    def _add(target: str, nets: list[ipaddress._BaseNetwork],
             hosts: set[str], wild: set[str], globs: set[str]) -> None:
        low = target.lower()
        if low.startswith("*.") and "*" not in low[2:]:   # plain "*.base" subdomain wildcard
            base = low[2:].lstrip(".")
            if base:
                wild.add(base)
            return
        if "*" in low or "?" in low:        # any other glob: *test*.acme.com, *.acme.*, …
            globs.add(low)
            return
        try:
            nets.append(ipaddress.ip_network(target, strict=False))
        except ValueError:
            hosts.add(low)

    def allow(self, target: str) -> None:
        target = target.strip()
        if not target:
            return
        if target.startswith("!"):          # "!x" in an allow context is an exclusion
            self.deny(target[1:])
            return
        self._add(target, self._nets, self._hosts, self._wild, self._globs)

    def deny(self, target: str) -> None:
        """Exclude a target: it is refused even if the allowlist would permit it."""
        target = target.strip().lstrip("!").strip()
        if not target:
            return
        self._add(target, self._deny_nets, self._deny_hosts, self._deny_wild, self._deny_globs)

    def clear(self) -> None:
        """Drop all allow and deny rules (keeps ``enabled`` as-is)."""
        self._nets, self._hosts, self._wild, self._globs = [], set(), set(), set()
        self._deny_nets, self._deny_hosts = [], set()
        self._deny_wild, self._deny_globs = set(), set()

    def load_text(self, text: str) -> None:
        """Add rules from text: one target per line, ``#`` starts a comment, a
        leading ``!`` marks an exclusion (deny)."""
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if line:
                self.allow(line)            # routes "!..." lines to deny()

    def load(self, path: str) -> None:
        self.load_text(Path(path).expanduser().read_text())

    @staticmethod
    def _match(target: str, nets: list[ipaddress._BaseNetwork],
               hosts: set[str], wild: set[str], globs: set[str]) -> bool:
        low = target.lower()
        if low in hosts:
            return True
        for base in wild:                   # "*.acme.co" matches acme.co and subdomains
            if low == base or low.endswith("." + base):
                return True
        for g in globs:                     # "*test*.acme.com", "*.acme.*", …
            if fnmatch.fnmatch(low, g):
                return True
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return False
        for n in nets:
            if isinstance(net, ipaddress.IPv4Network) and isinstance(n, ipaddress.IPv4Network):
                if net.subnet_of(n):
                    return True
            elif isinstance(net, ipaddress.IPv6Network) and isinstance(n, ipaddress.IPv6Network):
                if net.subnet_of(n):
                    return True
        return False

    def _denied(self, target: str) -> bool:
        return self._match(target, self._deny_nets, self._deny_hosts,
                           self._deny_wild, self._deny_globs)

    def _allowed(self, target: str) -> bool:
        return self._match(target, self._nets, self._hosts, self._wild, self._globs)

    # Precedence (most specific wins): an explicitly-listed exact host beats a
    # wildcard/glob on the other side. So a program's explicit in-scope exception to
    # a broad "*test*" exclusion is honoured, while the exclusion still blocks
    # everything else under the in-scope wildcard. An exact deny still wins outright.
    def _status(self, target: str) -> str:
        low = target.strip().lower()
        if not low:
            return "out"
        if low in self._deny_hosts:         # explicit exclusion: always wins
            return "excluded"
        if low in self._hosts:              # explicit in-scope host: beats wildcard/glob deny
            return "in"
        if self._denied(low):               # wildcard/glob/net exclusion
            return "excluded"
        return "in" if self._allowed(low) else "out"

    def check(self, targets: list[str]) -> None:
        if not self.enabled:
            return
        for t in targets:
            t = t.strip()
            if not t:
                continue
            status = self._status(t)
            if status == "excluded":        # exclusions win over the allowlist
                raise ScopeError(f"target excluded by scope deny-list: {t}")
            if status != "in":
                raise ScopeError(f"target out of scope: {t} (add it with `scope allow {t}`)")

    def classify(self, target: str) -> str:
        """Scope status of a single target, without raising. One of:
        ``'off'`` (gate disabled), ``'excluded'`` (hit the deny-list),
        ``'in'`` (inside the allowlist), or ``'out'`` (neither). Shares the exact
        matching the gate enforces, so UI labels can't drift from ``check``."""
        if not self.enabled:
            return "off"
        return self._status(target)

    def _allow_repr(self) -> set[str]:
        """Allow rules as canonical strings (for set comparison in :meth:`diff`)."""
        return ({str(n) for n in self._nets}
                | {"*." + w for w in self._wild}
                | set(self._globs) | set(self._hosts))

    def _deny_repr(self) -> set[str]:
        """Deny rules as canonical strings, without the ``!`` marker."""
        return ({str(n) for n in self._deny_nets}
                | {"*." + w for w in self._deny_wild}
                | set(self._deny_globs) | set(self._deny_hosts))

    def diff(self, allow: list[str], deny: list[str] | None = None) -> ScopeDiff:
        """What :meth:`sync` to ``allow``/``deny`` would change, without mutating.

        The desired rules are normalized exactly as the gate stores them (lower-cased
        hosts, ``*.base`` wildcards, CIDRs canonicalized), so the diff can't drift
        from what a sync actually does."""
        probe = Scope(allow=allow, deny=deny, enabled=False)
        cur_a, cur_d = self._allow_repr(), self._deny_repr()
        new_a, new_d = probe._allow_repr(), probe._deny_repr()
        return ScopeDiff(
            allow_added=sorted(new_a - cur_a),
            allow_removed=sorted(cur_a - new_a),
            deny_added=sorted(new_d - cur_d),
            deny_removed=sorted(cur_d - new_d),
        )

    def sync(self, allow: list[str], deny: list[str] | None = None) -> ScopeDiff:
        """Reconcile the gate to exactly ``allow``/``deny`` (a program's current scope):
        add what's new, **drop what's gone**. Returns the :class:`ScopeDiff` applied.

        Unlike repeated :meth:`allow`/:meth:`load` (which only ever add), this removes
        rules the program no longer lists — so a host taken out of scope stops being
        testable. ``enabled`` is preserved. Any rule not present in the new scope is
        removed, including ones added by hand, so preview with :meth:`diff` first."""
        changes = self.diff(allow, deny)
        self.clear()
        for a in allow or []:
            self.allow(a)
        for d in deny or []:
            self.deny(d)
        return changes

    def show(self) -> list[str]:
        allow = ([str(n) for n in self._nets]
                 + sorted("*." + w for w in self._wild)
                 + sorted(self._globs)
                 + sorted(self._hosts))
        deny = (["!" + str(n) for n in self._deny_nets]
                + sorted("!*." + w for w in self._deny_wild)
                + sorted("!" + g for g in self._deny_globs)
                + sorted("!" + h for h in self._deny_hosts))
        return allow + deny
