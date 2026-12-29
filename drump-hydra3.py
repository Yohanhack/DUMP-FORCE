#!/usr/bin/env python3
# ============================================================
# DRUMP WEB INSPECTOR v3.4
# WEB APPLICATION INTELLIGENCE ENGINE       # Created by: Yohan Hack
# + HYDRA ATTACK AUTOMATION + FORM ANALYZER
# ============================================================
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from urllib.parse import parse_qs, urlparse

from core import resolve_target, tls_report
from crawler import crawl_site
from reports import save_reports

try:
    from hydra_form import Form, extract_forms, guess_fields
    HYDRA_FORM_AVAILABLE = True
    HYDRA_IMPORT_ERROR = ""
except ImportError as exc:
    HYDRA_FORM_AVAILABLE = False
    HYDRA_IMPORT_ERROR = str(exc)

# COLORS
R = "\033[1;31m"
G = "\033[1;32m"
C = "\033[1;36m"
P = "\033[1;35m"
Y = "\033[1;33m"
W = "\033[1;37m"
GR = "\033[0;90m"
NC = "\033[0m"


def banner():
    os.system("clear")
    print(R + r"""
    ██████╗ ██████╗ ██╗   ██╗███╗   ███╗██████╗
    ██╔══██╗██╔══██╗██║   ██║████╗ ████║██╔══██╗
    ██║  ██║██████╔╝██║   ██║██╔████╔██║██████╔╝
    ██║  ██║██╔══██╗██║   ██║██║╚██╔╝██║██╔═══╝
    ██████╔╝██║  ██║╚██████╔╝██║ ╚═╝ ██║██║
    ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝╚═╝
    """ + NC)
    print(C + "          WEB INSPECTOR ENGINE" + NC)
    print(P + "          WEB APPLICATION INTELLIGENCE" + NC)
    print(Y + "          VERSION 3.4 - HYDRA EDITION" + NC)
    print(G + "          CREATED BY YOHAN HACK" + NC)
    print(R + "━" * 58 + NC)
    print(GR + "  [ DNS ] [ TLS ] [ HTTP ] [ HTML ] [ SECURITY ] [ HYDRA ]" + NC)
    print(R + "━" * 58 + NC)


# ------------------------------------------------------------ embedded Form

class Form:
    """Minimal local Form used when hydra_form.Form is unavailable.
    Compatible with the hydra_form.Form contract (action, method, inputs)."""

    def __init__(self, action="", method="GET", inputs=None):
        self.action = action or ""
        self.method = (method or "GET").upper()
        self.inputs = list(inputs or [])

    def named(self):
        """Yield (name, type, value) tuples for named inputs only."""
        for name, itype, value in self.inputs:
            if name is None:
                continue
            yield name, str(itype or "text").lower(), str(value or "")

    def __repr__(self):
        return f"Form({self.method} {self.action}, {len(self.inputs)} inputs)"


# ------------------------------------------------------------ display helpers

def show_data(title, data):
    print()
    print(P + "━" * 58 + NC)
    print(C + "  " + title + NC)
    print(P + "━" * 58 + NC)
    if data is None or data == [] or data == {}:
        print(Y + "  No items found." + NC)
        return
    if isinstance(data, (dict, list)):
        output = json.dumps(data, indent=2, ensure_ascii=False)
    else:
        output = str(data)
    for line in output.splitlines():
        print(W + "  " + line + NC)


def show_forms(forms):
    if not forms:
        print(Y + "  No forms detected." + NC)
        return
    for number, form in enumerate(forms, 1):
        method = str(form.get("method", "GET")).upper()
        color = Y if method == "GET" else G
        print(P + "\n  ┌── FORM " + str(number) + NC)
        print(C + "  ID      : " + W + str(form.get("id") or "-") + NC)
        print(C + "  METHOD  : " + color + method + NC)
        print(C + "  ACTION  : " + W + str(form.get("action_resolved", form.get("action", "-"))) + NC)
        print(C + "  ENCODING TYPE : " + W + str(form.get("enctype", "-")) + NC)
        fields = form.get("fields", [])
        print(Y + "  FIELDS (" + str(len(fields)) + ")" + NC)
        for field in fields:
            ftype = str(field.get("type", "text"))
            color = R if ftype == "password" else C
            print(color + "    • " + str(field.get("tag", "input")) + " [" + ftype + "]" + NC)
            print(W + "      name         : " + str(field.get("name") or "-") + NC)
            print(W + "      id           : " + str(field.get("id") or "-") + NC)
            print(W + "      required     : " + str(field.get("required", False)) + NC)
            print(W + "      placeholder  : " + str(field.get("placeholder") or "-") + NC)
            print(W + "      autocomplete : " + str(field.get("autocomplete") or "-") + NC)


def show_findings(findings):
    if not findings:
        print(G + "  No findings recorded." + NC)
        return
    for finding in findings:
        severity = str(finding.get("severity", "info")).lower()
        color = R if severity in ("critical", "high") else Y if severity in ("warning", "medium") else C
        print(color + "\n  [" + severity.upper() + "] " + str(finding.get("title", "Observation")) + NC)
        print(W + "  Evidence          : " + str(finding.get("evidence", "-")) + NC)
        print(W + "  Confidence       : " + str(finding.get("confidence", "-")) + NC)
        print(G + "  Recommendation  : " + str(finding.get("recommendation", "-")) + NC)


def show_routes(page):
    routes = page.get("route_hints", [])
    if not routes:
        print(Y + "  No route hints found." + NC)
        return
    print(Y + "  POTENTIAL ROUTES — NOT VERIFIED" + NC)
    for route in routes:
        print(C + "  [?] " + W + str(route) + NC)


def show_security_headers(page, scheme):
    for item in page.get("security_headers", []):
        name = item.get("header", "Unknown")
        present = item.get("present", False)
        if name == "Strict-Transport-Security" and scheme != "https":
            print(G + "  [N/A] " + name + " — HTTP connection" + NC)
        elif present:
            print(G + "  [OK] " + name + NC)
        else:
            print(Y + "  [ABSENT] " + name + NC)


# ------------------------------------------------------------ enrichment

def enrich_pages(pages, target):
    for page in pages:
        findings = page.setdefault("findings", [])
        if target.get("scheme") != "https":
            findings[:] = [
                f for f in findings
                if "Strict-Transport-Security" not in f.get("title", "")
            ]
        for form in page.get("forms", []):
            method = str(form.get("method", "GET")).upper()
            fields = form.get("fields", [])
            sensitive = [
                field for field in fields
                if str(field.get("type", "")).lower() == "password"
                or any(word in str(field.get("name", "")).lower()
                       for word in ("password", "passwd", "token", "secret"))
            ]
            if method == "GET" and sensitive:
                exists = any(
                    f.get("type") == "sensitive_get_form"
                    and f.get("form_id") == form.get("id")
                    for f in findings
                )
                if not exists:
                    findings.append({
                        "type": "sensitive_get_form",
                        "form_id": form.get("id", ""),
                        "title": "Sensitive field in a GET form",
                        "severity": "warning",
                        "confidence": "high",
                        "evidence": "Un formulaire GET contient un champ sensible. "
                                    "Les valeurs soumises peuvent apparaître dans l'URL.",
                        "recommendation": "Utiliser POST et HTTPS pour transmettre les identifiants."
                    })


# ------------------------------------------------------------ hydra helpers

def _dict_to_form(page, form_dict):
    action = form_dict.get("action_resolved") or form_dict.get("action") or page.get("url", "")
    method = str(form_dict.get("method", "GET")).upper()
    inputs = []
    for field in form_dict.get("fields", []):
        name = field.get("name")
        if not name:
            continue
        itype = str(field.get("type", "text")).lower()
        value = str(field.get("value", "") or "")
        inputs.append((name, itype, value))
    return Form(action=action, method=method, inputs=inputs)


def _normalize_host_port(action_url, fallback_port=None):
    """Split a URL into (host, port, path). Never returns 'host:port:port'.

    Rules:
      - host  : bare hostname only (no scheme, no port, no path)
      - port  : int, taken from URL, or fallback_port, or scheme default
      - path  : starts with '/', defaults to '/'
    """
    parsed = urlparse(action_url or "")
    host = parsed.hostname or parsed.netloc or ""
    # strip any port if it snuck in via netloc (defensive)
    if ":" in host and not host.startswith("["):
        host = host.split(":", 1)[0]
    if parsed.port:
        port = int(parsed.port)
    elif fallback_port:
        port = int(fallback_port)
    else:
        port = 443 if (parsed.scheme or "").lower() == "https" else 80
    path = parsed.path or "/"
    if parsed.query:
        path = path + "?" + parsed.query
    return host, port, path


def _build_form_string(form, user_field, pass_field,
                       fail=None, success=None,
                       multipart=False, headers=None):
    """Build (module, host, port, form_string) for hydra.

    form_string is the hydra URL+fields string. It carries ONLY the path,
    never the hostname or port — hydra takes host & port as separate args.
    """
    host, port, path = _normalize_host_port(form.action)

    # build query/body string
    kv = []
    for name, itype, value in form.named():
        if itype in ("submit", "button", "reset", "image"):
            continue
        kv.append(f"{name}={value}")

    # replace ^USER^ / ^PASS^ markers on their respective fields
    parts = []
    for name, itype, value in form.named():
        if itype in ("submit", "button", "reset", "image"):
            continue
        if name == user_field:
            parts.append(f"{name}=^USER^")
        elif name == pass_field:
            parts.append(f"{name}=^PASS^")
        else:
            parts.append(f"{name}={value}")
    body_str = "&".join(parts)

    if form.method.upper() == "GET":
        module = "http-get-form"
        base = f"{path}?{body_str}" if body_str else path
    else:
        module = "http-post-form"
        base = f"{path}:{body_str}:" if body_str else f"{path}::"

    # extras
    extras = []
    if headers:
        for hname, hvalue in headers.items():
            # escape ':' inside header value
            safe = str(hvalue).replace(":", "\\:")
            extras.append(f"H={hname}\\: {safe}")
    if success:
        extras.append(f"S={success}")
    elif fail:
        extras.append(f"F={fail}")

    if module == "http-get-form":
        # http-get-form string: /path?q=1:F=...  (or S=...)
        suffix = ":" + ":".join(extras) if extras else ""
        form_string = f"{base}{suffix}"
    else:
        suffix = ":".join(extras)
        form_string = f"{base}{suffix}"

    return module, host, port, form_string


def _which_hydra():
    binary = shutil.which("hydra")
    if binary:
        return binary
    for candidate in ("/usr/bin/hydra", "/usr/local/bin/hydra"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _run_hydra(host, port, module, form_string,
               userlist=None, passlist=None,
               single_user=None, single_pass=None,
               threads=16, tasks=8, stop_on_first=True,
               verbose=False, debug=False, dry_run=False):
    """Build & execute the hydra command. host MUST be bare, port in -s."""
    binary = _which_hydra()
    if not binary:
        print(R + "  [!] hydra introuvable dans le PATH." + NC)
        return 127

    # hard guard: never pass host:port to hydra
    host = host.split(":")[0]

    cmd = [binary, "-t", str(threads), "-T", str(tasks)]
    if stop_on_first:
        cmd.append("-f")
    if verbose:
        cmd.append("-V")
    if debug:
        cmd.append("-d")
    cmd += ["-s", str(port)]

    if single_user:
        cmd += ["-l", str(single_user)]
    elif userlist:
        cmd += ["-L", str(userlist)]

    if single_pass:
        cmd += ["-p", str(single_pass)]
    elif passlist:
        cmd += ["-P", str(passlist)]

    cmd += [host, module, form_string]

    printable = " ".join(
        f"'{c}'" if (" " in c or ":" in c or "&" in c or "^" in c) else c
        for c in cmd
    )
    print(Y + "  [*] " + printable + "\n" + NC)

    if dry_run:
        print(G + "  [dry-run] commande non exécutée." + NC)
        return 0

    try:
        proc = subprocess.run(cmd, check=False)
        return proc.returncode
    except FileNotFoundError:
        print(R + "  [!] impossible de lancer hydra." + NC)
        return 127
    except KeyboardInterrupt:
        print(Y + "\n  [!] hydra interrompu." + NC)
        return 130


# ------------------------------------------------------------ form analyzer

_AUTH_USER_WORDS = ("user", "username", "login", "email", "mail", "uname", "ident", "account")
_AUTH_PASS_WORDS = ("pass", "password", "pwd", "passwd", "passcode", "secret")
_TOKEN_WORDS = ("token", "apikey", "api_key", "access_token", "auth", "bearer", "session")
_IGNORED_TYPES = ("submit", "button", "reset", "image")


def _classify_field(name, itype, value):
    low = name.lower()
    if itype == "password":
        return "pass"
    if itype == "hidden":
        if any(w in low for w in _TOKEN_WORDS):
            return "token"
        return "hidden"
    if any(w in low for w in _AUTH_PASS_WORDS):
        return "pass"
    if any(w in low for w in _AUTH_USER_WORDS):
        return "user"
    if any(w in low for w in _TOKEN_WORDS):
        return "token"
    return "other"


def _effective_fields(form):
    out = []
    for name, itype, value in form.named():
        if itype in _IGNORED_TYPES:
            continue
        out.append({
            "name": name,
            "type": itype,
            "value": value,
            "role": _classify_field(name, itype, value),
        })
    return out


def _detect_body_type(form, form_dict):
    parsed = urlparse(form.action)
    query_keys = set(parse_qs(parsed.query).keys())
    enctype = str(form_dict.get("enctype", "") or "").lower()
    method = form.method.upper()

    if method == "GET":
        return {
            "kind": "query_string",
            "detail": "GET — paramètres transmis dans l'URL (query string).",
            "in_url": True,
            "in_body": False,
            "query_keys_pre_existing": sorted(query_keys),
        }
    if "multipart" in enctype:
        return {
            "kind": "multipart_body",
            "detail": "POST multipart/form-data — hydra doit utiliser M=.",
            "in_url": bool(query_keys),
            "in_body": True,
            "multipart": True,
            "query_keys_pre_existing": sorted(query_keys),
        }
    if "json" in enctype or "json" in str(form_dict.get("form_type", "")).lower():
        return {
            "kind": "json_body",
            "detail": "POST application/json — hydra ne gère pas le JSON natif.",
            "in_url": bool(query_keys),
            "in_body": True,
            "json": True,
            "query_keys_pre_existing": sorted(query_keys),
        }
    return {
        "kind": "urlencoded_body",
        "detail": "POST application/x-www-form-urlencoded — champs dans le request body.",
        "in_url": bool(query_keys),
        "in_body": True,
        "multipart": False,
        "query_keys_pre_existing": sorted(query_keys),
    }


def analyze_form(form, form_dict):
    fields = _effective_fields(form)
    body = _detect_body_type(form, form_dict)
    roles = [f["role"] for f in fields]

    users = [f["name"] for f in fields if f["role"] == "user"]
    passes = [f["name"] for f in fields if f["role"] == "pass"]
    tokens = [f["name"] for f in fields if f["role"] == "token"]
    hiddens = [f["name"] for f in fields if f["role"] == "hidden"]
    others = [f["name"] for f in fields if f["role"] == "other"]

    n_fields = len(fields)
    single_field = n_fields == 1
    has_user = bool(users)
    has_pass = bool(passes)
    has_pair = has_user and has_pass

    if single_field and passes and not users:
        conclusion = "single_field_password"
    elif single_field and users and not passes:
        conclusion = "single_field_user_only"
    elif has_pair:
        conclusion = "classic_user_pass"
    elif has_user and not has_pass:
        conclusion = "user_only_multi"
    elif not (has_user or has_pass):
        conclusion = "no_auth_fields"
    else:
        conclusion = "other"

    single_in_body = single_field and body["in_body"]
    single_in_query = single_field and body["in_url"]

    return {
        "field_count": n_fields,
        "fields": fields,
        "roles": roles,
        "user_fields": users,
        "pass_fields": passes,
        "token_fields": tokens,
        "hidden_fields": hiddens,
        "other_fields": others,
        "single_field": single_field,
        "single_field_in_body": single_in_body,
        "single_field_in_query": single_in_query,
        "body": body,
        "has_user": has_user,
        "has_pass": has_pass,
        "has_pair": has_pair,
        "conclusion": conclusion,
    }


def _conclusion_label(conclusion):
    labels = {
        "single_field_password": "CHAMP UNIQUE — mot de passe seul (POST body ou query)",
        "single_field_user_only": "CHAMP UNIQUE — utilisateur seul (énumération)",
        "classic_user_pass": "CLASSIQUE — paire user+pass",
        "user_only_multi": "MULTI — pas de champ mot de passe, seul l'utilisateur est attaquable",
        "no_auth_fields": "AUCUN champ d'authentification identifiable",
        "other": "AUTRE — configuration hydra manuelle nécessaire",
    }
    return labels.get(conclusion, conclusion)


def show_analysis(analysis):
    print()
    print(P + "━" * 58 + NC)
    print(C + "  FORM ANALYSIS" + NC)
    print(P + "━" * 58 + NC)

    print(C + "  Nombre de champs   : " + W + str(analysis["field_count"]) + NC)
    print(C + "  Champ unique       : " +
          (G + "OUI" + NC if analysis["single_field"] else Y + "NON" + NC))
    print(C + "  Champ unique en URL: " +
          (Y + "OUI (query string)" + NC if analysis["single_field_in_query"] else GR + "non" + NC))
    print(C + "  Champ unique dans le body: " +
          (G + "OUI (request body)" + NC if analysis["single_field_in_body"] else GR + "non" + NC))

    body = analysis["body"]
    print(C + "  Transport          : " + W + body["kind"] + NC)
    print(W + "      " + body["detail"] + NC)

    if analysis["hidden_fields"]:
        print(C + "  Champs cachés      : " + W + ", ".join(analysis["hidden_fields"]) + NC)
        print(GR + "      (à inclure tels quels dans la requête d'attaque — CSRF, session id...)" + NC)
    if analysis["token_fields"]:
        print(C + "  Champs tokenisés   : " + Y + ", ".join(analysis["token_fields"]) + NC)
    if analysis["user_fields"]:
        print(C + "  Champ(s) user      : " + G + ", ".join(analysis["user_fields"]) + NC)
    if analysis["pass_fields"]:
        print(C + "  Champ(s) pass      : " + R + ", ".join(analysis["pass_fields"]) + NC)
    if analysis["other_fields"]:
        print(C + "  Autres champs      : " + W + ", ".join(analysis["other_fields"]) + NC)

    print()
    print(P + "  ── CONCLUSION ──" + NC)
    print(C + "  " + W + _conclusion_label(analysis["conclusion"]) + NC)
    print(P + "━" * 58 + NC)


def hydra_candidates(report):
    out = []
    for page in report.get("crawl", {}).get("pages", []):
        for idx, form_dict in enumerate(page.get("forms", [])):
            form = _dict_to_form(page, form_dict)
            analysis = analyze_form(form, form_dict)
            out.append({
                "page_url": page.get("url", ""),
                "form_index": idx,
                "form_dict": form_dict,
                "form": form,
                "analysis": analysis,
                "user_field": analysis["user_fields"][0] if analysis["user_fields"] else None,
                "pass_field": analysis["pass_fields"][0] if analysis["pass_fields"] else None,
                "attackable": analysis["has_user"] or analysis["has_pass"],
            })
    return out


def show_hydra_candidates(candidates):
    print()
    print(P + "━" * 58 + NC)
    print(C + "  HYDRA — ATTACK CANDIDATES" + NC)
    print(P + "━" * 58 + NC)
    if not candidates:
        print(Y + "  No forms discovered in crawl." + NC)
        return
    for i, cand in enumerate(candidates, 1):
        a = cand["analysis"]
        flag = (Y + "SKIP " + NC) if not cand["attackable"] else (G + "READY" + NC)
        print(C + f"  [{i}] " + flag + C + "  " +
              W + f"{cand['form'].method} " + NC +
              C + cand["form"].action + NC)
        print(GR + f"       fields={a['field_count']}  "
                    f"single={a['single_field']}  "
                    f"body={a['body']['kind']}  "
                    f"conclusion={a['conclusion']}" + NC)
        if cand["attackable"]:
            if a["user_fields"]:
                print(W + "       user field : " + G + ", ".join(a["user_fields"]) + NC)
            if a["pass_fields"]:
                print(W + "       pass field : " + R + ", ".join(a["pass_fields"]) + NC)
        else:
            print(Y + "       aucun champ user ou pass identifiable" + NC)


def _ask(msg, default=None):
    suffix = f" [{default}]" if default is not None else ""
    val = input(Y + f"  {msg}" + suffix + " : " + NC).strip()
    if val == "" and default is not None:
        return default
    return val


def _ask_field_source(prompt_label, default_file):
    print()
    print(C + f"  ► {prompt_label}" + NC)
    print(W + "    1) valeur UNIQUE (fixée pour toute l'attaque)" + NC)
    print(W + f"    2) fichier WORDLIST (une entrée par ligne, ex. {default_file})" + NC)
    choice = _ask("Choix", "2")
    if choice == "2":
        path = _ask("Nom du fichier wordlist", default_file)
        return None, path
    val = _ask("Valeur unique")
    return val, None


def _ask_condition():
    print()
    print(C + "  ► CONFIRMATION DE SUCCÈS (condition hydra)" + NC)
    print(W + "    Hydra a besoin d'UNE chaîne de test :" + NC)
    print(GR + "      - F= : chaîne présente en cas d'ÉCHEC (login incorrect)" + NC)
    print(GR + "      - S= : chaîne présente en cas de SUCCÈS (connecté, welcome, dashboard...)" + NC)
    print(W + "    1) Fournir F= (chaîne d'échec — plus facile à observer)" + NC)
    print(W + "    2) Fournir S= (chaîne de succès)" + NC)
    print(W + "    3) Passer (utilise F=incorrect par défaut)" + NC)
    choice = _ask("Choix", "1")

    if choice == "1":
        fail = _ask("Chaîne d'échec (F=)", "incorrect")
        return fail, None
    elif choice == "2":
        success = _ask("Chaîne de succès (S=)", "")
        if not success:
            print(Y + "  Chaîne vide — repli sur F=incorrect." + NC)
            return "incorrect", None
        return None, success
    print(Y + "  Condition non fournie — F=incorrect par défaut." + NC)
    print(GR + "  Conseil : relance hydra avec -d, regarde la réponse d'un échec, puis reviens." + NC)
    return "incorrect", None


def _run_attack_flow(cand, threads=16, tasks=8, default_fail="incorrect",
                     cli_users=None, cli_passes=None,
                     cli_userlist=None, cli_passlist=None,
                     cli_success=None, cli_fail=None,
                     cli_verbose=False, cli_debug=False, cli_dry=False):
    form = cand["form"]
    analysis = cand["analysis"]

    print()
    print(P + "━" * 58 + NC)
    print(C + "  CONFIGURATION HYDRA — " + cand["form"].action + NC)
    print(P + "━" * 58 + NC)

    show_analysis(analysis)

    user_field = None
    pass_field = None

    if analysis["has_pair"]:
        user_field = analysis["user_fields"][0]
        pass_field = analysis["pass_fields"][0]
        print()
        print(C + f"  Champs détectés : user={user_field}  pass={pass_field}" + NC)
        if _ask("Override les noms de champs ? (y/N)", "N").lower() == "y":
            user_field = _ask("Nom du champ USER", user_field)
            pass_field = _ask("Nom du champ PASS", pass_field)

    elif analysis["single_field"]:
        if analysis["has_pass"] and not analysis["has_user"]:
            print()
            print(Y + "  Formulaire à CHAMP UNIQUE contenant un mot de passe." + NC)
            print(W + "  Hydra ne peut pas attaquer un mot de passe seul sans un identifiant fixe." + NC)
            mode = _ask("Mode attaque (1=user fixe + wordlist pass, 2=wordlist user + pass fixe, 3=annuler)", "1")
            if mode == "1":
                user_field = _ask("Nom du champ USER (absent du form — hydra l'injecte quand même)", "username")
                pass_field = analysis["pass_fields"][0]
            elif mode == "2":
                user_field = analysis["user_fields"][0] if analysis["user_fields"] else _ask("Nom du champ USER", "username")
                pass_field = _ask("Nom du champ PASS (absent du form)", "password")
            else:
                return None

        elif analysis["has_user"] and not analysis["has_pass"]:
            print()
            print(Y + "  Formulaire à CHAMP UNIQUE contenant un utilisateur." + NC)
            print(W + "  Enumération d'utilisateurs : hydra ne fait pas ça nativement, mais on peut tenter" + NC)
            print(W + "  userlist × passlist sur le champ unique." + NC)
            user_field = analysis["user_fields"][0]
            pass_field = _ask("Nom du champ PASS (absent du form)", "password")
        else:
            print(R + "  Champ unique non identifiable." + NC)
            return None
    else:
        print()
        print(Y + "  Formulaire multi-champs sans paire classique." + NC)
        if cli_users:
            user_field = analysis["user_fields"][0] if analysis["user_fields"] else _ask("Champ USER", "")
        else:
            user_field = _ask("Nom du champ USER (laisser vide si attaque pass-only)", "")
            user_field = user_field or None
        pass_field = _ask("Nom du champ PASS", analysis["pass_fields"][0] if analysis["pass_fields"] else "")
        pass_field = pass_field or None
        if not (user_field or pass_field):
            print(R + "  Impossible de configurer l'attaque." + NC)
            return None

    users_single = cli_users
    users_list = cli_userlist
    if user_field and not (users_single or users_list):
        users_single, users_list = _ask_field_source(
            f"Valeur ou wordlist pour le champ USER ({user_field})",
            default_file="users.txt"
        )
        if users_list and not os.path.isfile(users_list):
            print(R + f"  [!] Fichier introuvable : {users_list}" + NC)
            return None

    passes_single = cli_passes
    passes_list = cli_passlist
    if pass_field and not (passes_single or passes_list):
        passes_single, passes_list = _ask_field_source(
            f"Valeur ou wordlist pour le champ PASS ({pass_field})",
            default_file="wordlist.txt"
        )
        if passes_list and not os.path.isfile(passes_list):
            print(R + f"  [!] Fichier introuvable : {passes_list}" + NC)
            return None

    if cli_success:
        fail_val, success_val = None, cli_success
    elif cli_fail:
        fail_val, success_val = cli_fail, None
    else:
        fail_val, success_val = _ask_condition()

    t_in = _ask("Threads hydra (-t)", str(threads))
    tk_in = _ask("Tâches concurrentes (-T)", str(tasks))
    verbose = _ask("Mode verbeux (-V)? (y/N)", "Y" if cli_verbose else "N").lower() == "y"
    debug = _ask("Mode debug (-d)? (y/N)", "Y" if cli_debug else "N").lower() == "y"
    dry_run = _ask("Dry run (afficher la commande sans exécuter)? (y/N)",
                   "Y" if cli_dry else "N").lower() == "y"

    try:
        threads_num = int(t_in)
        tasks_num = int(tk_in)
    except ValueError:
        print(R + "  Valeur numérique invalide." + NC)
        return None

    extra_headers = {"X-Forwarded-For": "^RAND_IP^"}
    try:
        module, host, port, form_string = _build_form_string(
            form, user_field, pass_field,
            fail=fail_val, success=success_val,
            headers=extra_headers,
        )
    except Exception as err:
        print(R + f"  [!] Construction de la chaîne hydra impossible : {err}" + NC)
        return None

    print()
    print(P + "━" * 58 + NC)
    print(C + "  HYDRA — COMMANDE FINALE" + NC)
    print(P + "━" * 58 + NC)
    print(C + "  module  : " + W + module + NC)
    print(C + "  host    : " + W + host + NC)
    print(C + "  port    : " + W + str(port) + NC)
    print(C + "  string  : " + W + form_string + NC)
    if users_single:
        print(C + "  -l      : " + W + users_single + NC)
    elif users_list:
        print(C + "  -L      : " + W + users_list + NC)
    if passes_single:
        print(C + "  -p      : " + W + passes_single + NC)
    elif passes_list:
        print(C + "  -P      : " + W + passes_list + NC)
    print(P + "━" * 58 + NC)

    confirm = _ask("Lancer hydra maintenant ? (y/N)", "N" if dry_run else "Y")
    if confirm.lower() != "y" and not dry_run:
        print(Y + "  Annulé." + NC)
        return 0

    print()
    print(Y + "  [*] Lancement de hydra...\n" + NC)
    rc = _run_hydra(
        host, port, module, form_string,
        userlist=users_list, passlist=passes_list,
        single_user=users_single, single_pass=passes_single,
        threads=threads_num, tasks=tasks_num,
        stop_on_first=True,
        verbose=verbose, debug=debug, dry_run=dry_run,
    )

    print()
    if rc == 0:
        print(G + "  [✓] hydra terminé (code 0)." + NC)
    else:
        print(Y + f"  [!] hydra code de sortie : {rc}" + NC)
    return rc


def hydra_attack_menu(report):
    if not HYDRA_FORM_AVAILABLE:
        print(R + "\n[!] hydra_form.py non importable : " + HYDRA_IMPORT_ERROR + NC)
        print(Y + "    Place hydra_form.py à côté de DRUMP-INSPEC.py." + NC)
        return

    candidates = hydra_candidates(report)
    if not candidates:
        print(Y + "\n[!] Aucun formulaire à attaquer." + NC)
        return

    show_hydra_candidates(candidates)
    print()
    choice = _ask("Numéro du candidat (vide pour annuler)")
    if not choice:
        return
    try:
        idx = int(choice) - 1
        if idx < 0 or idx >= len(candidates):
            raise ValueError
    except ValueError:
        print(R + "  Sélection invalide." + NC)
        return

    cand = candidates[idx]
    if not cand["attackable"]:
        print(R + "  Ce formulaire n'a aucun champ user/pass exploitable." + NC)
        return

    _run_attack_flow(cand)


# ------------------------------------------------------------ menu

def interactive_menu(report):
    pages = report.get("crawl", {}).get("pages", [])
    if not pages:
        return

    def choose_page():
        if len(pages) == 1:
            return 0
        print()
        for i, page in enumerate(pages):
            print(C + f"  [{i + 1}] " + W + str(page.get("url", "Page inconnue")) + NC)
        try:
            choice = int(input(Y + "\n  Page number : " + NC))
            if 1 <= choice <= len(pages):
                return choice - 1
        except ValueError:
            pass
        print(R + "  Invalid selection." + NC)
        return None

    while True:
        print()
        print(P + "╔" + "═" * 56 + "╗" + NC)
        print(P + "║" + C + "             DRUMP — INSPECTION MENU                " + P + "║" + NC)
        print(P + "╠" + "═" * 56 + "╣" + NC)

        options = [
            ("1", "Scan Summary"),
            ("2", "DNS and Target Information"),
            ("3", "TLS and Certificate"),
            ("4", "Detected Technologies"),
            ("5", "Forms and Fields"),
            ("6", "HTTP Headers and Cookies"),
            ("7", "Links, Scripts, CSS and Images"),
            ("8", "Security Findings"),
            ("9", "Complete Page Information"),
            ("10", "Potential Routes"),
            ("11", "HYDRA — Analyze + Attack forms"),
            ("12", "HYDRA — Analyze all forms (no attack)"),
            ("0", "Exit Menu"),
        ]

        for number, label in options:
            if number in ("11", "12"):
                print(G + "  [" + number + "] " + W + label + NC)
            else:
                print(C + "  [" + number + "] " + W + label + NC)

        print(P + "╚" + "═" * 56 + "╝" + NC)

        choice = input(Y + "\n  DRUMP MENU » " + NC).strip()

        if choice == "0":
            print(G + "\n[✓] Returning to terminal." + NC)
            break

        elif choice == "1":
            show_data("RÉSUMÉ", report.get("summary", {}))
            show_data("ERREURS DU CRAWLER", report.get("crawl", {}).get("errors", []))

        elif choice == "2":
            show_data("DNS / TARGET INFORMATION", report.get("target", {}))

        elif choice == "3":
            show_data("TLS REPORT", report.get("tls", {}))

        elif choice == "11":
            hydra_attack_menu(report)

        elif choice == "12":
            cands = hydra_candidates(report)
            if not cands:
                print(Y + "\n  No forms to analyze." + NC)
            else:
                print()
                print(P + "━" * 58 + NC)
                print(C + "  ALL FORMS — DEEP ANALYSIS" + NC)
                print(P + "━" * 58 + NC)
                for i, cand in enumerate(cands, 1):
                    print()
                    print(C + f"  ═══ [{i}] " + W + f"{cand['form'].method} " + NC
                          + C + cand["form"].action + NC)
                    show_analysis(cand["analysis"])
                print()
                print(P + "━" * 58 + NC)
                print(C + "  SUMMARY" + NC)
                print(P + "━" * 58 + NC)
                n_total = len(cands)
                n_pair = sum(1 for c in cands if c["analysis"]["conclusion"] == "classic_user_pass")
                n_single_pwd = sum(1 for c in cands if c["analysis"]["conclusion"] == "single_field_password")
                n_single_usr = sum(1 for c in cands if c["analysis"]["conclusion"] == "single_field_user_only")
                n_no_auth = sum(1 for c in cands if c["analysis"]["conclusion"] == "no_auth_fields")
                n_other = n_total - n_pair - n_single_pwd - n_single_usr - n_no_auth
                print(C + "  Formulaires analysés : " + W + str(n_total) + NC)
                print(C + "  → paire user+pass   : " + G + str(n_pair) + NC)
                print(C + "  → champ unique pwd  : " + Y + str(n_single_pwd) + NC)
                print(C + "  → champ unique user : " + Y + str(n_single_usr) + NC)
                print(C + "  → aucun champ auth  : " + GR + str(n_no_auth) + NC)
                print(C + "  → autres            : " + GR + str(n_other) + NC)

        elif choice in ("4", "5", "6", "7", "8", "9", "10"):
            index = choose_page()
            if index is None:
                continue
            page = pages[index]

            if choice == "4":
                show_data("TECHNOLOGIES DÉTECTÉES", page.get("technologies", []))
            elif choice == "5":
                show_data("HTML FORMS", "")
                show_forms(page.get("forms", []))
            elif choice == "6":
                show_data("EN-TÊTES HTTP", page.get("headers", {}))
                show_data("COOKIES", page.get("cookies", []))
            elif choice == "7":
                show_data("LIENS", page.get("links", []))
                show_data("SCRIPTS", page.get("scripts", []))
                show_data("FEUILLES DE STYLE", page.get("stylesheets", []))
                show_data("IMAGES", page.get("images", []))
            elif choice == "8":
                show_data("SECURITY FINDINGS", "")
                show_findings(page.get("findings", []))
                show_data("SECURITY HEADERS", "")
                show_security_headers(page, report.get("target", {}).get("scheme", "http"))
            elif choice == "9":
                show_data("INSPECTION COMPLÈTE DE LA PAGE", page)
            elif choice == "10":
                show_data("INVENTAIRE DES ROUTES", "")
                show_routes(page)

        else:
            print(R + "[!] Unknown option." + NC)

        input(G + "\n  Press Enter to continue..." + NC)


# ------------------------------------------------------------ main

def main():
    banner()

    parser = argparse.ArgumentParser(description="DRUMP Web Inspector v3.4")
    parser.add_argument("url", nargs="?", help="Website URL to inspect")
    parser.add_argument("-p", "--pages", type=int, default=10, help="Maximum number of pages (1-50)")
    parser.add_argument("-d", "--depth", type=int, default=2, help="Crawler depth (0-4)")
    parser.add_argument("--out", default="reports", help="Report output directory")

    parser.add_argument("--hydra", action="store_true",
                        help="Après crawl, lancer l'attaque hydra sur --form-index")
    parser.add_argument("--analyze", action="store_true",
                        help="Après crawl, analyser tous les formulaires et conclure (pas d'attaque)")
    parser.add_argument("--form-index", type=int, default=0,
                        help="Index (parmi les candidats attackable) à attaquer avec --hydra")

    parser.add_argument("--user", help="Valeur unique pour le champ USER (-l)")
    parser.add_argument("--userlist", help="Fichier wordlist pour le champ USER (-L)")
    parser.add_argument("--pass", dest="single_pass", help="Valeur unique pour le champ PASS (-p)")
    parser.add_argument("--passlist", help="Fichier wordlist pour le champ PASS (-P)")
    parser.add_argument("--user-field", help="Nom du champ USER (override)")
    parser.add_argument("--pass-field", help="Nom du champ PASS (override)")

    parser.add_argument("--fail-string", help="Chaîne F= (échec de login)")
    parser.add_argument("--success-string", help="Chaîne S= (succès de login)")

    parser.add_argument("--threads", type=int, default=16)
    parser.add_argument("--tasks", type=int, default=8)
    parser.add_argument("-V", "--verbose", action="store_true")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--dry-run", action="store_true")

    args = parser.parse_args()

    url = args.url
    if not url:
        url = input(C + "\n  DRUMP " + R + "» " + W).strip()

    if not url:
        print(R + "\n[!] Empty URL." + NC)
        return 1
    if not 1 <= args.pages <= 50:
        print(R + "[!] Pages: minimum 1, maximum 50." + NC)
        return 1
    if not 0 <= args.depth <= 4:
        print(R + "[!] Depth: minimum 0, maximum 4." + NC)
        return 1

    try:
        print()
        print(Y + "[*] Initializing DRUMP..." + NC)
        target = resolve_target(url)
        print(G + "[✓] Target successfully resolved." + NC)
        print(C + "[+] Host : " + W + target["host"] + NC)
        for ip in target["ips"]:
            print(C + "[+] IP   : " + W + ip + NC)
        print(Y + "[*] Mode : " + W + target["network_scope"] + NC)
        print()
        print(P + "[+] Starting passive inspection..." + NC)

        if target["scheme"] == "https":
            tls = tls_report(target["host"], target["port"])
        else:
            tls = {"status": "not_applicable", "note": "HTTP connection without TLS."}

        results = crawl_site(target["url"], max_pages=args.pages, max_depth=args.depth)

        if not results["pages"]:
            raise RuntimeError("No usable page was found.")

        enrich_pages(results["pages"], target)

        total_forms = sum(len(page.get("forms", [])) for page in results["pages"])
        total_scripts = sum(len(page.get("scripts", [])) for page in results["pages"])
        total_links = sum(len(page.get("links", [])) for page in results["pages"])
        total_findings = sum(len(page.get("findings", [])) for page in results["pages"])

        report = {
            "tool": "DRUMP WEB INSPECTOR",
            "version": "3.4",
            "target": target,
            "tls": tls,
            "crawl": {
                "pages_visited": len(results["pages"]),
                "max_pages": args.pages,
                "max_depth": args.depth,
                "errors": results["errors"],
                "pages": results["pages"],
            },
            "summary": {
                "pages": len(results["pages"]),
                "forms": total_forms,
                "scripts": total_scripts,
                "links": total_links,
                "findings": total_findings,
            },
        }

        print()
        print(Y + "[+] Generating reports..." + NC)
        paths = save_reports(report, args.out)

        print()
        print(G + "┏" + "━" * 56 + "┓" + NC)
        print(G + "┃          DRUMP INSPECTION COMPLETED             ┃" + NC)
        print(G + "┗" + "━" * 56 + "┛" + NC)
        print()
        print(C + "  PAGES SCANNED : " + W + str(len(results["pages"])) + NC)
        print(C + "  FORMS     : " + W + str(total_forms) + NC)
        print(C + "  SCRIPTS         : " + W + str(total_scripts) + NC)
        print(C + "  LIENS           : " + W + str(total_links) + NC)
        print(C + "  FINDINGS    : " + W + str(total_findings) + NC)
        print()
        print(P + "  [ REPORT FILES ]" + NC)
        for kind, path in paths.items():
            print(G + "  [✓] " + W + kind.upper().ljust(8) + C + path + NC)

        if HYDRA_FORM_AVAILABLE:
            print()
            print(Y + "[*] Hydra module loaded — menu options [11]/[12] enabled." + NC)

        # ---- direct-attack mode
        if args.hydra:
            if not HYDRA_FORM_AVAILABLE:
                print(R + "\n[!] hydra_form.py non importable : " + HYDRA_IMPORT_ERROR + NC)
            else:
                candidates = hydra_candidates(report)
                attackable = [c for c in candidates if c["attackable"]]
                if not attackable:
                    print(Y + "\n[!] Aucun formulaire attaquable — passage au menu." + NC)
                    interactive_menu(report)
                else:
                    if args.form_index >= len(attackable):
                        print(Y + f"\n[!] form-index {args.form_index} hors plage "
                                  f"({len(attackable)} candidats)." + NC)
                        interactive_menu(report)
                    else:
                        cand = attackable[args.form_index]

                        if args.user_field:
                            cand["user_field"] = args.user_field
                            cand["analysis"]["user_fields"] = [args.user_field]
                            cand["analysis"]["has_user"] = True
                        if args.pass_field:
                            cand["pass_field"] = args.pass_field
                            cand["analysis"]["pass_fields"] = [args.pass_field]
                            cand["analysis"]["has_pass"] = True

                        _run_attack_flow(
                            cand,
                            threads=args.threads,
                            tasks=args.tasks,
                            default_fail=args.fail_string or "incorrect",
                            cli_users=args.user,
                            cli_passes=args.single_pass,
                            cli_userlist=args.userlist,
                            cli_passlist=args.passlist,
                            cli_success=args.success_string,
                            cli_fail=args.fail_string,
                            cli_verbose=args.verbose,
                            cli_debug=args.debug,
                            cli_dry=args.dry_run,
                        )
                        interactive_menu(report)

        # ---- analyze-only mode
        elif args.analyze:
            if not HYDRA_FORM_AVAILABLE:
                print(R + "\n[!] hydra_form.py non importable : " + HYDRA_IMPORT_ERROR + NC)
            else:
                cands = hydra_candidates(report)
                if not cands:
                    print(Y + "\n[!] Aucun formulaire à analyser." + NC)
                else:
                    print()
                    print(P + "━" * 58 + NC)
                    print(C + "  ALL FORMS — DEEP ANALYSIS" + NC)
                    print(P + "━" * 58 + NC)
                    for i, cand in enumerate(cands, 1):
                        print()
                        print(C + f"  ═══ [{i}] " + W + f"{cand['form'].method} " + NC
                              + C + cand["form"].action + NC)
                        show_analysis(cand["analysis"])
                    print()
                    print(P + "━" * 58 + NC)
                    print(C + "  SUMMARY" + NC)
                    print(P + "━" * 58 + NC)
                    n_total = len(cands)
                    n_pair = sum(1 for c in cands if c["analysis"]["conclusion"] == "classic_user_pass")
                    n_single_pwd = sum(1 for c in cands if c["analysis"]["conclusion"] == "single_field_password")
                    n_single_usr = sum(1 for c in cands if c["analysis"]["conclusion"] == "single_field_user_only")
                    n_no_auth = sum(1 for c in cands if c["analysis"]["conclusion"] == "no_auth_fields")
                    print(C + "  Formulaires analysés : " + W + str(n_total) + NC)
                    print(C + "  → paire user+pass   : " + G + str(n_pair) + NC)
                    print(C + "  → champ unique pwd  : " + Y + str(n_single_pwd) + NC)
                    print(C + "  → champ unique user : " + Y + str(n_single_usr) + NC)
                    print(C + "  → aucun champ auth  : " + GR + str(n_no_auth) + NC)
                interactive_menu(report)

        else:
            interactive_menu(report)

        print()
        print(R + "━" * 58 + NC)
        print(P + "       DRUMP WEB INSPECTOR v3.4" + NC)
        print(Y + "       CREATED BY YOHAN HACK" + NC)
        print(R + "━" * 58 + NC)
        return 0

    except KeyboardInterrupt:
        print(Y + "\n[!] Scan interrupted." + NC)
        return 130
    except Exception as error:
        print(R + "\n[!] DRUMP ERROR: " + str(error) + NC)
        return 1


if __name__ == "__main__":
    sys.exit(main())
