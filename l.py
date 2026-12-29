#!/usr/bin/env python3
# ============================================================
# HYDRA FORM BRIDGE v3.4 — PORT-AWARE EDITION
# Turns a discovered HTML form into a hydra form string,
# then (optionally) runs the attack.
# Drops into the DRUMP tree next to core.py / crawler.py.
#
# API compatible with drump-hydra2.py:
#   run_hydra(form, user_field, pass_field, user_source, pass_source,
#             fail_str, success_str, threads, tasks, verbose, debug, dry,
#             target_override=None) -> dict | None
# ============================================================

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qs, quote, urljoin, urlparse

R = "\033[1;31m"
G = "\033[1;32m"
C = "\033[1;36m"
Y = "\033[1;33m"
W = "\033[1;37m"
GR = "\033[0;90m"
NC = "\033[0m"


# ---------------------------------------------------------------- data model

@dataclass
class Form:
    action: str = ""
    method: str = "GET"
    inputs: list = field(default_factory=list)  # (name, type, value)

    def named(self):
        return [(n, t, v) for (n, t, v) in self.inputs if n]

    def __repr__(self):
        return f"<Form {self.method} {self.action} fields={[n for n, _, _ in self.named()]}>"


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = Form(
                action=a.get("action", "") or "",
                method=(a.get("method") or "GET").upper(),
            )
            self.forms.append(self._cur)
        elif tag in ("input", "select", "textarea") and self._cur is not None:
            name = a.get("name")
            if not name:
                return
            itype = (a.get("type") or tag).lower()
            self._cur.inputs.append((name, itype, a.get("value", "") or ""))

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def extract_forms(html: str, base_url: str) -> list:
    p = _FormParser()
    p.feed(html)
    for f in p.forms:
        f.action = urljoin(base_url, f.action) if f.action else base_url
    return p.forms


# ---------------------------------------------------------------- field guess

USER_HINTS = ("user", "username", "login", "email", "mail", "uname", "ident")
PASS_HINTS = ("pass", "password", "pwd", "passwd", "secret", "passcode")
SKIP_TYPES = ("submit", "button", "image", "reset", "hidden-file")


def guess_fields(form: Form):
    """Return (user_field, pass_field) or (None, None)."""
    user = pwd = None
    for name, itype, _ in form.named():
        low = name.lower()
        if itype == "password" and pwd is None:
            pwd = name
        elif any(h in low for h in USER_HINTS) and user is None:
            user = name
        elif any(h in low for h in PASS_HINTS) and pwd is None:
            pwd = name
    return user, pwd


# ---------------------------------------------------------------- url parsing

_PORT_RX = re.compile(
    r"^(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*)://(?P<host>[^/:?#]+)"
    r"(?::(?P<port>\d+))?(?P<rest>.*)$"
)


def parse_form_url(url: str):
    """Split an action URL into (scheme, host, port, path, explicit_port).

    Gère http://127.0.0.1:3000, https://target:8443/x, URLs relatives, et
    fallback défaut (80/443) si le port n'est pas explicite.

    Retourne :
      scheme         : 'http' | 'https' | ''   (vide si URL relative)
      host           : str | ''                 (vide si URL relative)
      port           : int                      (0 si relatif)
      path           : str                      (chemin + ?query, ex '/login')
      explicit_port  : bool                     (True si ':PORT' dans l'URL)
    """
    if not url:
        return "", "", 0, "/", False

    # URL relative type "/login" (pas protocol-relative)
    if url.startswith("/") and not url.startswith("//"):
        return "", "", 0, url, False

    m = _PORT_RX.match(url)
    if m:
        scheme = (m.group("scheme") or "").lower()
        host = m.group("host") or ""
        port_raw = m.group("port")
        rest = m.group("rest
