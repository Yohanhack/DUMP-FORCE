#!/usr/bin/env python3
# ============================================================
# DRUMP WEB INSPECTOR v3.2
# WEB APPLICATION INTELLIGENCE ENGINE
# Created by: Yohan Hack
# + HYDRA ATTACK AUTOMATION MODULE
# ============================================================

import argparse
import json
import os
import shlex
import subprocess
import sys
from urllib.parse import urlparse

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
    print(Y + "          VERSION 3.2 - HYDRA EDITION" + NC)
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
    """Convert a crawler form dict to a hydra_form.Form object."""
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


def hydra_candidates(report):
    """Walk every page, produce attack candidates (page, form_dict, Form, user_f, pass_f)."""
    out = []
    for page in report.get("crawl", {}).get("pages", []):
        for idx, form_dict in enumerate(page.get("forms", [])):
            form = _dict_to_form(page, form_dict)
            user_field, pass_field = guess_fields(form)
            out.append({
                "page_index": 0,
                "page_url": page.get("url", ""),
                "form_index": idx,
                "form_dict": form_dict,
                "form": form,
                "user_field": user_field,
                "pass_field": pass_field,
                "attackable": bool(user_field and pass_field),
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
        flag = G + "READY" + NC if cand["attackable"] else Y + "SKIP " + NC
        print(C + f"  [{i}] " + flag + C + "  " +
              W + f"{cand['form'].method} " + NC +
              C + cand["form"].action + NC)
        if cand["attackable"]:
            print(W + "       user field : " + C + cand["user_field"] + NC)
            print(W + "       pass field : " + C + cand["pass_field"] + NC)
        else:
            print(Y + "       user/pass fields not auto-detected" + NC)
        print(GR + "       fields     : " +
              ", ".join(n for n, _, _ in cand["form"].named()) + NC)


def _ask(default_msg, default=None):
    prompt = Y + f"  {default_msg}" + (f" [{default}]" if default is not None else "") + " : " + NC
    val = input(prompt).strip()
    if val == "" and default is not None:
        return default
    return val


def _ask_list_or_single(label, example_file):
    """Ask user for either a single value or a file. Returns (single, list_path)."""
    print()
    print(C + f"  {label}" + NC)
    print(W + "    1) single value" + NC)
    print(W + "    2) list file (same directory as DRUMP)" + NC)
    choice = _ask("Choice", "1")
    if choice == "2":
        path = _ask(f"Filname for {label} (e.g. {example_file})")
        single = None
        list_path = path
    else:
        single = _ask(f"Value for {label}")
        list_path = None
    return single, list_path


def hydra_attack_menu(report):
    if not HYDRA_AVAILABLE:
        print(R + "\n[!] hydra_form.py not importable: " + HYDRA_IMPORT_ERROR + NC)
        print(Y + "    Place hydra_form.py next to DRUMP-INSPEC.py and retry." + NC)
        return

    candidates = hydra_candidates(report)
    if not candidates:
        print(Y + "\n[!] No forms to attack." + NC)
        return

    show_hydra_candidates(candidates)
    print()
    choice = _ask("Choose candidate number (or blank to cancel)")
    if not choice:
        return
    try:
        idx = int(choice) - 1
        if idx < 0 or idx >= len(candidates):
            raise ValueError
    except ValueError:
        print(R + "  Invalid selection." + NC)
        return

    cand = candidates[idx]
    form = cand["form"]

    if not cand["attackable"]:
        print()
        print(Y + "  Auto-detection failed. Fill in manually." + NC)
        u = _ask("User field name")
        p = _ask("Pass field name")
        if not (u and p):
            print(R + "  Aborted." + NC)
            return
        user_field, pass_field = u, p
    else:
        user_field = cand["user_field"]
        pass_field = cand["pass_field"]
        print()
        print(G + f"  Auto-detected: user={user_field}  pass={pass_field}" + NC)
        change = _ask("Override fields? (y/N)", "N").lower()
        if change == "y":
            user_field = _ask("User field", user_field)
            pass_field = _ask("Pass field", pass_field)

    print()
    print(C + "  ── ATTACK CONFIGURATION ──" + NC)

    mode = _ask("Condition mode (F= fail string / S= success string)", "F").upper()
    condition_str = None
    if mode == "S":
        condition_str = _ask("Success login string (S=)", "")
    else:
        condition_str = _ask("Fail login string (F=)", "incorrect")
    fail = condition_str if mode != "S" else None
    success = condition_str if mode == "S" else None

    print()
    users_single, users_list = _ask_list_or_single("USERNAMES", "users.txt")
    if users_list:
        if not os.path.isfile(users_list):
            print(R + f"  [!] File not found: {users_list}" + NC)
            return
    print()
    passes_single, passes_list = _ask_list_or_single("PASSWORDS", "wordlist.txt")
    if passes_list:
        if not os.path.isfile(passes_list):
            print(R + f"  [!] File not found: {passes_list}" + NC)
            return

    print()
    threads = _ask("Hydra threads (-t)", "16")
    tasks = _ask("Concurrent targets (-T)", "8")
    verbose = _ask("Verbose (-V)? (Y/N)", "N").lower() == "y"
    debug = _ask("Debug (-d)? (Y/N)", "N").lower() == "y"
    dry_run = _ask("Dry run (show command only)? (Y/N)", "N").lower() == "y"

    try:
        threading = int(threads)
        task_num = int(tasks)
    except ValueError:
        print(R + "  Invalid thread count." + NC)
        return

    try:
        module, host, string = build_form_string(
            form, user_field, pass_field,
            fail=fail, success=success,
            multipart=(str(cand["form_dict"].get("enctype", "")).lower().startswith("multipart")),
            headers={"X-Forwarded-For": "^RAND_IP^"},
        )
    except Exception as err:
        print(R + f"  [!] Could not build hydra string: {err}" + NC)
        return

    print()
    print(P + "━" * 58 + NC)
    print(C + "  HYDRA COMMAND" + NC)
    print(P + "━" * 58 + NC)

    port = urlparse(form.action).port or (443 if form.action.startswith("https") else 80)

    print()
    print(Y + "  [*] Launching...\n" + NC)
    rc = run_hydra(
        host, port, module, string,
        userlist=users_list, passlist=passes_list,
        single_user=users_single, single_pass=passes_single,
        threads=threading, tasks=task_num,
        stop_on_first=True,
        verbose=verbose, debug=debug, dry_run=dry_run,
    )

    print()
    if rc == 0:
        print(G + "  [✓] Hydra finished successfully." + NC)
    else:
        print(Y + f"  [*] Hydra exit code: {rc}" + NC)


# ---------------------------------------------------------------- menu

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
            ("11", "HYDRA — Attack Forms (brute-force)"),
            ("0", "Exit Menu")
        ]

        for number, label in options:
            if number == "11":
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


# ---------------------------------------------------------------- main

def main():
    banner()

    parser = argparse.ArgumentParser(description="DRUMP Web Inspector v3.2")
    parser.add_argument("url", nargs="?", help="Website URL to inspect")
    parser.add_argument("-p", "--pages", type=int, default=10, help="Maximum number of pages (1-50)")
    parser.add_argument("-d", "--depth", type=int, default=2, help="Crawler depth (0-4)")
    parser.add_argument("--out", default="reports", help="Report output directory")
    parser.add_argument("--hydra", action="store_true",
                        help="After crawl, jump straight into HYDRA attack menu")
    parser.add_argument("--userlist", help="Username list file (hydra)")
    parser.add_argument("--passlist", help="Password list file (hydra)")
    parser.add_argument("--user", help="Single username (hydra)")
    parser.add_argument("--pass", dest="single_pass", help="Single password (hydra)")
    parser.add_argument("--fail-string", default="incorrect",
                        help="Invalid-login string for hydra F= (default: 'incorrect')")
    parser.add_argument("--success-string", default=None,
                        help="Success string for hydra S= (overrides --fail-string)")
    parser.add_argument("--form-index", type=int, default=0,
                        help="Which form to auto-attack when --hydra is passed (0-based)")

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
            "version": "3.2",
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
            print(Y + "[*] Hydra module loaded — menu option [11] enabled." + NC)

        # Direct attack path if --hydra passed on CLI
        if args.hydra:
            if not HYDRA_AVAILABLE:
                print(R + "\n[!] hydra_form.py not importable: " + HYDRA_IMPORT_ERROR + NC)
            else:
                candidates = hydra_candidates(report)
                attackable = [c for c in candidates if c["attackable"]]
                if not attackable:
                    print(Y + "\n[!] No attackable forms. Continuing to menu." + NC)
                    interactive_menu(report)
                else:
                    if args.form_index >= len(attackable):
                        print(Y + f"\n[!] form-index {args.form_index} out of range "
                                  f"({len(attackable)} attackable)." + NC)
                        interactive_menu(report)
                    else:
                        cand = attackable[args.form_index]
                        fail = args.success_string if args.success_string else args.fail_string
                        success = args.success_string if args.success_string else None
                        fail_val = None if args.success_string else args.fail_string
                        try:
                            module, host, string = build_form_string(
                                cand["form"],
                                cand["user_field"],
                                cand["pass_field"],
                                fail=fail_val,
                                success=success,
                                multipart=str(cand["form_dict"].get("enctype", "")).lower().startswith("multipart"),
                                headers={"X-Forwarded-For": "^RAND_IP^"},
                            )
                            port = urlparse(cand["form"].action).port or (
                                443 if cand["form"].action.startswith("https") else 80
                            )
                            print()
                            print(P + "━" * 58 + NC)
                            print(C + "  HYDRA ATTACK — " + cand["form"].action + NC)
                            print(P + "━" * 58 + NC)
                            print(C + "  module    : " + W + module + NC)
                            print(C + "  target    : " + W + host + ":" + str(port) + NC)
                            print(C + "  string    : " + W + string + NC)
                            print()
                            rc = run_hydra(
                                host, port, module, string,
                                userlist=args.userlist, passlist=args.passlist,
                                single_user=args.user, single_pass=args.single_pass,
                                threads=16, tasks=8, stop_on_first=True,
                            )
                            if rc == 0:
                                print(G + "\n[✓] Hydra finished." + NC)
                        except Exception as err:
                            print(R + f"\n[!] Hydra error: {err}" + NC)
                        interactive_menu(report)
        else:
            interactive_menu(report)

        print()
        print(R + "━" * 58 + NC)
        print(P + "       DRUMP WEB INSPECTOR v3.2" + NC)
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
