#!/usr/bin/env python3
# ============================================================
# DRUMP WEB INSPECTOR v3.3
# WEB APPLICATION INTELLIGENCE ENGINE
# Created by: Yohan Hack
# + HYDRA ATTACK AUTOMATION + FORM ANALYZER
# ============================================================

import argparse
# import inspect
import json
import os
import re
import sys
from urllib.parse import parse_qs, urlparse

from core import resolve_target, tls_report
from crawler import crawl_site
from reports import save_reports

try:
    from hydra_form import (
        Form,
        extract_forms,
        guess_fields,
        build_form_string,
        run_hydra,
    )
    HYDRA_AVAILABLE = True
    HYDRA_IMPORT_ERROR = ""
except ImportError as exc:
    HYDRA_AVAILABLE = False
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
    print(Y + "          VERSION 3.3 - HYDRA EDITION" + NC)
    print(G + "          CREATED BY YOHAN HACK" + NC)
    print(R + "━" * 58 + NC)
    print(GR + "  [ DNS ] [ TLS ] [ HTTP ] [ HTML ] [ SECURITY ] [ HYDRA ]" + NC)
    print(R + "━" * 58 + NC)


# ---------------------------------------------------------------- display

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


# ---------------------------------------------------------------- enrichment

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
                        "evidence": "Un formulaire GET contient un champ sensible. Les valeurs soumises peuvent apparaître dans l'URL.",
                        "recommendation": "Utiliser POST et HTTPS pour transmettre les identifiants."
                    })


# ---------------------------------------------------------------- hydra bridge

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


# ---------------------------------------------------------------- form analyzer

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
            "detail": "POST multipart/form-data — request body découpé en parties, hydra doit utiliser M=.",
            "in_url": bool(query_keys),
            "in_body": True,
            "multipart": True,
            "query_keys_pre_existing": sorted(query_keys),
        }
    if "json" in enctype or "json" in str(form_dict.get("form_type", "")).lower():
        return {
            "kind": "json_body",
            "detail": "POST application/json — champs dans le corps JSON (hydra form module ne gère pas le JSON natif, prévoir un adaptateur ou un content-type personnalisé).",
            "in_url": bool(query_keys),
            "in_body": True,
            "json": True,
            "query_keys_pre_existing": sorted(query_keys),
        }
    return {
        "kind": "urlencoded_body",
        "detail": "POST application/x-www-form-urlencoded — champs dans le request body (clé=valeur&clé=valeur).",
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
        if not cand["attackable"]:
            flag = Y + "SKIP " + NC
        else:
            flag = G + "READY" + NC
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
    else:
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
    else:
        print(Y + "  Condition non fournie — F=incorrect par défaut." + NC)
        print(GR + "  Conseil : relance hydra avec -d, regarde la réponse d'un échec, puis reviens." + NC)
        return "incorrect", None


# ---------------------------------------------------------------- host/port (correction principale)

def _split_host_port(url, fallback_scheme="http"):
    """Extrait hostname nu et port numérique depuis une URL ou un netloc.
    Corrige le bug '127.0.0.1:3000:3000' où le port était collé au host."""
    raw = str(url or "").strip()
    if not raw:
        return None, None
    if "://" not in raw:
        raw = f"{fallback_scheme}://{raw}"
    parsed = urlparse(raw)
    hostname = parsed.hostname  # déjà sans port, minuscule, sans crochets IPv6
    if parsed.port:
        port = parsed.port
    else:
        port = 443 if parsed.scheme == "https" else 80
    return hostname, port


def _hydra_paramstring(form, user_field, pass_field, extra=None):
    """Construit la form-string hydra : field1=val1&field2=^USER^&field3=^PASS^...
    Garde l'ordre original du formulaire, insère les champs cachés, place ^USER^ et ^PASS^."""
    extra = extra or {}
    parts = []
    seen_user = False
    seen_pass = False

    seen_names = set()

    for name, itype, value in form.named():
        if itype in _IGNORED_TYPES:
            continue
        if name == user_field:
            parts.append(f"{name}=^USER^")
            seen_user = True
        elif name == pass_field:
            parts.append(f"{name}=^PASS^")
            seen_pass = True
        else:
            v = extra.get(name, value) or ""
            parts.append(f"{name}={v}")
        seen_names.add(name)

    # Champs cachés présents dans extra mais pas dans les inputs captés
    for name, value in extra.items():
        if name in seen_names:
            continue
        parts.append(f"{name}={value}")

    # Fallback si user_field/pass_field ne figuraient pas dans les inputs
    if user_field and not seen_user:
        parts.append(f"{user_field}=^USER^")
    if pass_field and not seen_pass:
        parts.append(f"{pass_field}=^PASS^")

    return "&".join(parts)


def _dispatch_run_hydra(**kwargs):
    """Appelle run_hydra en ne passant que les paramètres acceptés par sa signature."""
    try:
        params = inspect.signature(run_hydra).parameters
    except (TypeError, ValueError):
        return run_hydra(**kwargs)
    accepted = {key: val for key, val in kwargs.items() if key in params}
    return run_hydra(**accepted)


def _run_attack_flow(cand, threads=16, tasks=8, default_fail="incorrect",
                     cli_users=None, cli_passes=None,
                     cli_userlist=None, cli_passlist=None,
                     cli_success=None, cli_fail=None,
                     cli_verbose=False, cli_debug=False, cli_dry=False):
    """Interactive flow to configure and run hydra on a single candidate."""
    form = cand["form"]
    analysis = cand["analysis"]

    print()
    print(P + "━" * 58 + NC)
    print(C + "  CONFIGURATION HYDRA — " + cand["form"].action + NC)
    print(P + "━" * 58 + NC)

    show_analysis(analysis)

    # --- Champs user/pass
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

    elif analysis["conclusion"] == "single_field_password":
        pass_field = analysis["pass_fields"][0]
        print()
        print(Y + "  Champ unique mot de passe — aucun champ utilisateur dans le formulaire." + NC)
        print(W + "  Hydra exige un -l/-L : l'identifiant sera injecté tel quel dans le champ détecté." + NC)
        user_field = None

    elif analysis["conclusion"] in ("user_only_multi", "single_field_user_only"):
        user_field = analysis["user_fields"][0]
        pass_field = None
        print()
        print(Y + "  Seul un champ utilisateur est présent — pas de bruteforce de mot de passe." + NC)
        print(GR + "  Hydra tournera en mode énumération : -L <userlist> -p <valeur factice>." + NC)

    else:
        print()
        print(R + "  Aucun champ exploitable identifié — abandon de la configuration." + NC)
        return None

    # --- Sources user/pass
    single_user = single_pass = None
    userlist = passlist = None

    if user_field is not None:
        if cli_users is not None or cli_userlist is not None:
            single_user, userlist = cli_users, cli_userlist
        else:
            single_user, userlist = _ask_field_source(f"VALEURS pour « {user_field} »", "users.txt")

    if pass_field is not None:
        if cli_passes is not None or cli_passlist is not None:
            single_pass, passlist = cli_passes, cli_passlist
        else:
            single_pass, passlist = _ask_field_source(f"VALEURS pour « {pass_field} »", "passwords.txt")

    if pass_field is None and single_pass is None and passlist is None:
        single_pass = "x"

    # --- Champs cachés (CSRF, session, etc.)
    extra = {}
    if analysis["hidden_fields"]:
        print()
        print(C + "  ► CHAMPS CACHÉS À REPRENDRE TELS QUELS" + NC)
        print(GR + "    Ils sont envoyés avec chaque tentative (CSRF, session, source...)." + NC)
        for field in analysis["fields"]:
            if field["role"] in ("hidden", "token", "other"):
                val = field.get("value", "")
                if val:
                    extra[field["name"]] = val
                    print(W + f"    {field['name']} = {val[:60]}" + NC)

    # --- Condition de succès
    if cli_fail is not None or cli_success is not None:
        fail, success = cli_fail, cli_success
    else:
        fail, success = _ask_condition()
    cond = f"F={fail}" if fail else f"S={success}"

    # --- Construction de la requête hydra
    paramstring = _hydra_paramstring(form, user_field, pass_field, extra=extra)
    parsed_action = urlparse(form.action)
    path = parsed_action.path or "/"
    service = "http-get-form" if form.method.upper() == "GET" else "http-post-form"
    request = f"{path}:{paramstring}:{cond}"

    # --- CORRECTION PORT : hostname nu + port séparé via -s
    page_hostname, page_port = _split_host_port(cand["page_url"])
    action_hostname, action_port = _split_host_port(form.action)

    host = action_hostname or page_hostname
    port = action_port or page_port

    if not host:
        print(R + "  Impossible de déterminer le host cible." + NC)
        return None

    # --- Commande finale
    cmd = ["hydra"]
    if single_user:
        cmd += ["-l", single_user]
    elif userlist:
        cmd += ["-L", userlist]
    if single_pass:
        cmd += ["-p", single_pass]
    elif passlist:
        cmd += ["-P", passlist]
    cmd += [
        "-t", str(threads),
        "-f",
        "-s", str(port),
        host, service, request,
    ]
    if cli_verbose:
        cmd.append("-V")
    if cli_debug:
        cmd.append("-d")

    print()
    print(P + "━" * 58 + NC)
    print(C + "  COMMANDE HYDRA" + NC)
    print(P + "━" * 58 + NC)
    print(W + "  " + " ".join(cmd) + NC)
    print(GR + "  " + f"{parsed_action.scheme or 'http'}://{host}:{port}{path}" + NC)

    if cli_dry:
        print(Y + "\n  DRY-RUN — rien n'est exécuté." + NC)
        return {"command": cmd, "request": request, "service": service, "executed": False}

    if not HYDRA_AVAILABLE:
        print(R + "\n  Module hydra_form indisponible : " + HYDRA_IMPORT_ERROR + NC)
        print(Y + "  Copie la commande ci-dessus et lance-la manuellement." + NC)
        return None

    print(C + "\n  ► Lancement de hydra...\n" + NC)
    result = _dispatch_run_hydra(
        form=form,
        form_string=paramstring,
        action=form.action,
        method=form.method.upper(),
        host=host,
        port=port,
        threads=threads,
        tasks=tasks,
        userlist=userlist,
        passlist=passlist,
        single_user=single_user,
        single_pass=single_pass,
        fail=fail,
        success=success,
        verbose=cli_verbose,
        debug=cli_debug,
        command=cmd,
    )
    return {"command": cmd, "result": result, "executed": True}


# ---------------------------------------------------------------- menu hydra

def interactive_hydra_menu(report, threads=16, tasks=8, **flags):
    candidates = hydra_candidates(report)
    show_hydra_candidates(candidates)

    attackable = [c for c in candidates if c["attackable"]]
    if not attackable:
        print()
        print(Y + "  Aucun formulaire attaquable — fin du module hydra." + NC)
        return []

    print()
    choice = _ask("Numéro du formulaire à attaquer (0 = quitter)", "0")
    try:
        index = int(choice)
    except ValueError:
        print(R + "  Entrée invalide." + NC)
        return []

    if index == 0:
        return []

    if index < 1 or index > len(attackable):
        print(R + "  Index hors limites." + NC)
        return []

    result = _run_attack_flow(attackable[index - 1], threads=threads, tasks=tasks, **flags)
    return [result] if result else []


# ---------------------------------------------------------------- cli

def parse_args():
    parser = argparse.ArgumentParser(description="DRUMP Web Inspector v3.3")

    parser.add_argument("url", nargs="?", help="Website URL to inspect")
    parser.add_argument("-p", "--pages", type=int, default=10,
                        help="Maximum number of pages (1-50)")
    parser.add_argument("-d", "--depth", type=int, default=2,
                        help="Crawler depth (0-4)")
    parser.add_argument("--out", default="reports", help="Report output directory")

    # hydra direct-attack options
    parser.add_argument("--hydra", action="store_true",
                        help="Après crawl, lancer l'attaque hydra sur --form-index")
    parser.add_argument("--analyze", action="store_true",
                        help="Après crawl, analyser tous les formulaires et conclure (pas d'attaque)")
    parser.add_argument("--form-index", type=int, default=0,
                        help="Index (parmi les candidats attackable) à attaquer avec --hydra")

    # hydra auth options (CLI-side, bypass les prompts interactifs)
    parser.add_argument("--user", help="Valeur unique pour le champ USER (-l)")
    parser.add_argument("--userlist", help="Fichier wordlist pour le champ USER (-L)")
    parser.add_argument("--pass", dest="single_pass",
                        help="Valeur unique pour le champ PASS (-p)")
    parser.add_argument("--passlist", help="Fichier wordlist pour le champ PASS (-P)")
    parser.add_argument("--user-field", help="Nom du champ USER (override)")
    parser.add_argument("--pass-field", help="Nom du champ PASS (override)")

    # condition confirmation
    parser.add_argument("--fail-string", help="Chaîne F= (échec de login)")
    parser.add_argument("--success-string", help="Chaîne S= (succès de login)")

    # hydra tuning
    parser.add_argument("--threads", type=int, default=16)
    parser.add_argument("--tasks", type=int, default=8)
    parser.add_argument("-V", "--verbose", action="store_true")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--dry-run", action="store_true")

    return parser.parse_args()


# ---------------------------------------------------------------- main

def main():
    banner()
    args = parse_args()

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
            tls = {
                "status": "not_applicable",
                "note": "HTTP connection without TLS."
            }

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
            "version": "3.3",
            "target": target,
            "tls": tls,
            "crawl": {
                "pages_visited": len(results["pages"]),
                "max_pages": args.pages,
                "max_depth": args.depth,
                "errors": results["errors"],
                "pages": results["pages"]
            },
            "summary": {
                "pages": len(results["pages"]),
                "forms": total_forms,
                "scripts": total_scripts,
                "links": total_links,
                "findings": total_findings
            }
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

        if HYDRA_AVAILABLE:
            print()
            print(Y + "[*] Hydra module loaded — menu options [11]/[12] enabled." + NC)

        # -----------------------------------------------------------
        # Direct-attack mode via --hydra
        # -----------------------------------------------------------
        if args.hydra:
            if not HYDRA_AVAILABLE:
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

                        # Respect CLI overrides on field names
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

        # -----------------------------------------------------------
        # Analyze-only mode via --analyze
        # -----------------------------------------------------------
        elif args.analyze:
            if not HYDRA_AVAILABLE:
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
                        print(C + f"  ═══ [{i}] " + W + f"{cand['form'].method} " + NC + C + cand["form"].action + NC)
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
        print(P + "       DRUMP WEB INSPECTOR v3.3" + NC)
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
