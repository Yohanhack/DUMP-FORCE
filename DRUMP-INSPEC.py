
#!/usr/bin/env python3
# ============================================================
# DRUMP WEB INSPECTOR v3.1
# WEB APPLICATION INTELLIGENCE ENGINE
# Created by: Yohan Hack
# ============================================================

import argparse
import sys
import os

from core import resolve_target, tls_report
from crawler import crawl_site
from reports import save_reports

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
    print(Y + "          VERSION 3.0 - NEON EDITION" + NC)
    print(G + "          CREATED BY YOHAN HACK" + NC)

    print(R + "━" * 58 + NC)

    print(
        GR + "  [ DNS ] [ TLS ] [ HTTP ] [ HTML ] [ SECURITY ]"
        + NC
    )

    print(R + "━" * 58 + NC)



import json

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



# DRUMP v3.1 NEON INTELLIGENCE

def enrich_pages(pages, target):
    for page in pages:
        findings = page.setdefault("findings", [])

        if target.get("scheme") != "https":
            findings[:] = [
                f for f in findings
                if "Strict-Transport-Security" not in
                f.get("title", "")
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

            print(color + "    • " + str(field.get("tag", "input")) +
                  " [" + ftype + "]" + NC)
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

        print(color + "\n  [" + severity.upper() + "] " +
              str(finding.get("title", "Observation")) + NC)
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


def interactive_menu(report):
    pages = report.get("crawl", {}).get("pages", [])

    if not pages:
        return

    def choose_page():
        if len(pages) == 1:
            return 0

        print()
        for i, page in enumerate(pages):
            print(C + f"  [{i + 1}] " + W +
                  str(page.get("url", "Page inconnue")) + NC)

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
            ("0", "Exit Menu")
        ]

        for number, label in options:
            print(C + "  [" + number + "] " + W + label + NC)

        print(P + "╚" + "═" * 56 + "╝" + NC)

        choice = input(Y + "\n  DRUMP MENU » " + NC).strip()

        if choice == "0":
            print(G + "\n[✓] Returning to terminal." + NC)
            break

        elif choice == "1":
            show_data("RÉSUMÉ", report.get("summary", {}))
            show_data("ERREURS DU CRAWLER",
                      report.get("crawl", {}).get("errors", []))

        elif choice == "2":
            show_data("DNS / TARGET INFORMATION",
                      report.get("target", {}))

        elif choice == "3":
            show_data("TLS REPORT", report.get("tls", {}))

        elif choice in ("4", "5", "6", "7", "8", "9", "10"):
            index = choose_page()
            if index is None:
                continue

            page = pages[index]

            if choice == "4":
                show_data("TECHNOLOGIES DÉTECTÉES",
                          page.get("technologies", []))

            elif choice == "5":
                show_data("HTML FORMS", "")
                show_forms(page.get("forms", []))

            elif choice == "6":
                show_data("EN-TÊTES HTTP",
                          page.get("headers", {}))
                show_data("COOKIES",
                          page.get("cookies", []))

            elif choice == "7":
                show_data("LIENS", page.get("links", []))
                show_data("SCRIPTS", page.get("scripts", []))
                show_data("FEUILLES DE STYLE",
                          page.get("stylesheets", []))
                show_data("IMAGES", page.get("images", []))

            elif choice == "8":
                show_data("SECURITY FINDINGS", "")
                show_findings(page.get("findings", []))
                show_data("SECURITY HEADERS", "")
                show_security_headers(
                    page, report.get("target", {}).get("scheme", "http")
                )

            elif choice == "9":
                show_data("INSPECTION COMPLÈTE DE LA PAGE", page)

            elif choice == "10":
                show_data("INVENTAIRE DES ROUTES", "")
                show_routes(page)

        else:
            print(R + "[!] Unknown option." + NC)

        input(G + "\n  Press Enter to continue..." + NC)


def main():

    banner()

    parser = argparse.ArgumentParser(
        description="DRUMP Web Inspector v3.1"
    )

    parser.add_argument(
        "url",
        nargs="?",
        help="Website URL to inspect"
    )

    parser.add_argument(
        "-p", "--pages",
        type=int,
        default=10,
        help="Maximum number of pages (1-50)"
    )

    parser.add_argument(
        "-d", "--depth",
        type=int,
        default=2,
        help="Crawler depth (0-4)"
    )

    parser.add_argument(
        "--out",
        default="reports",
        help="Report output directory"
    )

    args = parser.parse_args()

    url = args.url

    if not url:
        url = input(
            C + "\n  DRUMP " + R + "» " + W
        ).strip()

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

        print(
            Y + "[*] Mode : " +
            W + target["network_scope"] + NC
        )

        print()
        print(P + "[+] Starting passive inspection..." + NC)

        if target["scheme"] == "https":

            tls = tls_report(
                target["host"],
                target["port"]
            )

        else:

            tls = {
                "status": "not_applicable",
                "note": "HTTP connection without TLS."
            }

        results = crawl_site(
            target["url"],
            max_pages=args.pages,
            max_depth=args.depth
        )

        if not results["pages"]:
            raise RuntimeError(
                "No usable page was found."
            )

        enrich_pages(results["pages"], target)

        total_forms = sum(
            len(page.get("forms", []))
            for page in results["pages"]
        )

        total_scripts = sum(
            len(page.get("scripts", []))
            for page in results["pages"]
        )

        total_links = sum(
            len(page.get("links", []))
            for page in results["pages"]
        )

        total_findings = sum(
            len(page.get("findings", []))
            for page in results["pages"]
        )

        report = {

            "tool": "DRUMP WEB INSPECTOR",
            "version": "3.0",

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

        paths = save_reports(
            report,
            args.out
        )

        print()
        print(G + "┏" + "━" * 56 + "┓" + NC)
        print(G + "┃          DRUMP INSPECTION COMPLETED             ┃" + NC)
        print(G + "┗" + "━" * 56 + "┛" + NC)

        print()

        print(C + "  PAGES SCANNED : " + W +
              str(len(results["pages"])) + NC)

        print(C + "  FORMS     : " + W +
              str(total_forms) + NC)

        print(C + "  SCRIPTS         : " + W +
              str(total_scripts) + NC)

        print(C + "  LIENS           : " + W +
              str(total_links) + NC)

        print(C + "  FINDINGS    : " + W +
              str(total_findings) + NC)

        print()
        print(P + "  [ REPORT FILES ]" + NC)

        for kind, path in paths.items():

            print(
                G + "  [✓] " +
                W + kind.upper().ljust(8) +
                C + path + NC
            )

        interactive_menu(report)

        print()
        print(R + "━" * 58 + NC)
        print(P + "       DRUMP WEB INSPECTOR v3.1" + NC)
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

