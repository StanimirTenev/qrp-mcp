"""Row 1058: which TLS server has no key-exchange group set, server by server.

Until 0.63.0 one group set anywhere closed the question for the whole tree: the same server read
`not_established` alone and `hybrid_partial` beside another one with X25519MLKEM768. The question is
now asked of each server:

- nginx: a `server` block that listens with ssl or quic. The group is set in the block, in the block
  around it (`http`, `stream`) or in a file one of them includes ("These directives are inherited from
  the previous configuration level if and only if ...": ngx_http_ssl_module, ssl_ecdh_curve, contexts
  http and server; ngx_stream_ssl_module, stream and server);
- Apache: a `<VirtualHost>` with TLS on, or the server configuration around it (mod_ssl 2.4,
  SSLOpenSSLConfCmd, contexts server config and virtual host);
- HAProxy: a `bind ... ssl` line, or `ssl-default-bind-curves` in its file (3.0, 3.1);
- every other place that configures TLS: its file.

A file read from two files has the group only where both give it. What is not resolved is not
settled: `include` of a file outside the tree, a chain of more than _DEPTH includes. An absolute
`include /etc/nginx/conf.d/*.conf` is read as the same place beside the including file.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import adaptive, assets, confidence, detectors

_DEPTH = 10
_BLOCK = re.compile(r"^\s*([A-Za-z_]+)\b[^{]*\{")
_NGINX_SERVER = re.compile(r"^\s*server\s*\{")
_NGINX_LISTEN = re.compile(r"^\s*listen\s+([^;]+);")
_NGINX_SSL_ON = re.compile(r"^\s*ssl\s+on\s*;")
_VHOST = re.compile(r"^\s*<VirtualHost\b", re.I)
_VHOST_END = re.compile(r"^\s*</VirtualHost\s*>", re.I)
_ENGINE = re.compile(r"^\s*SSLEngine\s+(\w+)", re.I)
_CONTEXTS = {"http", "stream", "mail"}


class _File:
    """The servers of one configuration file, and what is set around them, by context."""

    def __init__(self) -> None:
        self.servers: list[dict[str, Any]] = []
        self.group: set[str] = set()                    # the contexts that set a group
        self.includes: list[tuple[str, str]] = []       # (context, include target) around the servers


def _sets_group(statement: str) -> bool:
    """A group setting of the listener's side that names a group."""
    setting = assets._group_setting(statement)
    if setting is None or assets.upstream_hop(statement):
        return False
    return statement[setting.end():].strip(" \t\"'=:;").lower() not in ("", "auto")


def _read(lines: list[str], group_lines: set[int], tls_lines: set[int]) -> _File:
    out = _File()
    stack: list[str] = []               # the names of the open nginx blocks
    server: dict[str, Any] | None = None
    depth = 0                           # of the stack where the server began
    engine = {"around": ""}
    for n, raw in enumerate(lines, 1):
        words = raw.split("#", 1)[0].split()
        if words[:1] == ["bind"] and "ssl" in words:
            out.servers.append({"line": n, "end": n, "server": "HAProxy bind", "tls": True,
                                "includes": [], "group": n in group_lines and "curves" in words})
            continue
        for st in assets.nginx_statements(raw):
            if server is None and (_NGINX_SERVER.match(st) or _VHOST.match(st)):
                nginx = not _VHOST.match(st)
                server = {"line": n, "server": "nginx server" if nginx else "Apache VirtualHost",
                          "context": next((b for b in stack if b in _CONTEXTS), ""),
                          "tls": False, "listen": False, "engine": "", "group": False, "includes": []}
                depth = len(stack)
            block = _BLOCK.match(st)
            if block:
                stack.append(block.group(1))
            elif st.strip() == "}" and stack:
                stack.pop()
            context = server["context"] if server else next((b for b in stack if b in _CONTEXTS), "")
            if n in group_lines and _sets_group(st):
                if server:
                    server["group"] = True
                else:
                    out.group.add(context)
            include = adaptive._INCLUDE.match(st)
            if include and include.group(1) in ("include", "Include", "IncludeOptional"):
                target = include.group(2).strip().rstrip(";").strip().strip("\"'")
                if target:
                    (server["includes"].append(target) if server
                     else out.includes.append((context, target)))
            on = _ENGINE.match(st)
            if on:
                (server or engine)["engine" if server else "around"] = on.group(1).lower()
            if server:
                listen = _NGINX_LISTEN.match(st)
                if listen:
                    server["listen"] = True
                    if set(listen.group(1).split()[1:]) & {"ssl", "quic"}:
                        server["tls"] = True
                if _NGINX_SSL_ON.match(st):
                    server["tls"] = True
                if n in tls_lines and not server["listen"] and server["server"].startswith("nginx"):
                    server["place"] = True
                if (_VHOST_END.match(st) if server["server"].startswith("Apache")
                        else len(stack) <= depth and "}" in st):
                    server["end"] = n
                    out.servers.append(server)
                    server = None
    if server:                          # never closed: it runs to the end of the file
        out.servers.append({**server, "end": len(lines)})
    for s in out.servers:
        if s["server"].startswith("Apache"):
            named = any(s["line"] <= n <= s["end"] for n in tls_lines)
            s["tls"] = (s["engine"] or engine["around"] or ("on" if named else "")) not in ("", "off")
        elif s.get("place") and not s["listen"]:
            s["tls"] = True
    out.servers = [s for s in out.servers if s["tls"]]
    return out


class _Includes:
    """Which file, in which context of it, has a group set for what it holds."""

    def __init__(self, files: dict[str, _File], read: set[str], root: Path) -> None:
        self.files, self.read, self.root = files, read, root
        self.resolved: dict[tuple[str, str], list[str]] = {}
        self.links = {(rel, context): [self.of(rel, target) for c, target in f.includes if c == context]
                      for rel, f in files.items() for context in {c for c, _ in f.includes}}
        # A file has a group for the block that includes it: its own, or one of a file it includes.
        self.has = {(rel, context) for rel, f in files.items() for context in f.group}
        for _ in range(_DEPTH):
            more = {node for node, lists in self.links.items() if node not in self.has
                    and any((child, "") in self.has for files_of in lists for child in files_of)}
            if not more:
                break
            self.has |= more
        # A file is given a group by the files that include it, where every one of them gives it.
        self.parents: dict[str, set[tuple[str, str]]] = {}
        for node, lists in self.links.items():
            for files_of in lists:
                for child in files_of:
                    if child != node[0]:
                        self.parents.setdefault(child, set()).add(node)
        self.given: set[str] = set()
        for _ in range(_DEPTH):
            more_files = {child for child, nodes in self.parents.items() if child not in self.given
                          and all(node in self.has or node[1] == "" and node[0] in self.given
                                  for node in nodes)}
            if not more_files:
                break
            self.given |= more_files

    def of(self, rel: str, target: str) -> list[str]:
        here = rel.rsplit("/", 1)[0] if "/" in rel else ""
        key = (target, here)
        if key not in self.resolved:
            found = adaptive._resolve(target, rel, self.read, self.root, None).get("files") or []
            parts = target.split("/")
            if target.startswith("/"):
                # Written for the machine it is installed on: the same place beside this file.
                for i in range(1, len(parts)):
                    if found := self.beside(here, "/".join(parts[i:]), rel):
                        break
            self.resolved[key] = found
        return self.resolved[key]

    def beside(self, here: str, target: str, rel: str) -> list[str]:
        got = adaptive._resolve(target, rel, self.read, self.root, None)
        return [f for f in got.get("files") or [] if got["status"] == "followed" and (
            not here or f.startswith(here + "/"))]

    def settled(self, rel: str, server: dict[str, Any]) -> bool:
        context = server.get("context", "")
        return (server["group"] or (rel, context) in self.has or context == "" and rel in self.given
                or any((child, "") in self.has for target in server["includes"]
                       for child in self.of(rel, target)))


def not_settled(result: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    """The TLS servers of the files read with no group set: path, line, end and what each is."""
    tls = result.get("tls_termination") or {}
    groups: dict[str, set[int]] = {}
    places: dict[str, set[int]] = {}
    for p in tls.get("configured_in") or []:
        (groups if p["basis"] == "configured_group" else places).setdefault(p["path"], set()).add(p["line"])
    decided = {(a["path"], a["line"]) for a in result["evidence"]["protocols"] if a.get("policy")}
    read = result.get("files_read") or []
    files: dict[str, _File] = {}
    lines_of: dict[str, list[str]] = {}
    for rel in read:
        known = rel in groups or rel in places
        config = confidence._is_config(rel)
        if not (known or config):
            continue
        try:
            lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        lines_of[rel] = lines
        if config:
            files[rel] = _read(lines, groups.get(rel, set()), places.get(rel, set()))
    links = _Includes(files, set(read), root)
    out = []
    blocks = False
    for rel, f in files.items():
        blocks = blocks or bool(f.servers)
        out += [{"path": rel, "line": s["line"], "end": s["end"], "server": s["server"]}
                for s in f.servers if not links.settled(rel, s)]
    for rel, at in places.items():
        f = files.get(rel) or _File()
        if rel not in lines_of or f.servers or blocks and rel in links.parents:
            continue            # its servers are asked, or the servers of the files that include it
        own = [n for n in sorted(at) if (rel, n) not in decided and n <= len(lines_of[rel])
               and not assets.upstream_hop(lines_of[rel][n - 1])]
        set_here = [n for n in groups.get(rel, ()) if n <= len(lines_of[rel])
                    and not assets.upstream_hop(lines_of[rel][n - 1])]
        if own and not set_here and not (rel in links.given or (rel, "") in links.has):
            out.append({"path": rel, "line": own[0], "end": len(lines_of[rel]),
                        "server": "TLS settings of this file"})
    # A server of the test code does not answer for the product; alone, it is what there is.
    if any(not detectors.in_test_code(rel) for rel in {*places, *groups}):
        out = [x for x in out if not detectors.in_test_code(x["path"])]
    return sorted(out, key=lambda x: (x["path"], x["line"]))
