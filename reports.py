
# DRUMP v3.0 — JSON, TXT and HTML report writer
import html
import json
import os
from datetime import datetime


def _flatten(report):
    lines = [
        "DRUMP WEB INSPECTOR v3.0",
        "Created by: Yohan Hack",
        "Generated: " + datetime.now().astimezone().isoformat(),
        "=" * 68,
        "TARGET",
        json.dumps(
            report.get("target", {}),
            indent=2,
            ensure_ascii=False
        ),
        "",
        "TLS",
        json.dumps(
            report.get("tls", {}),
            indent=2,
            ensure_ascii=False
        ),
        "",
        "SUMMARY",
        json.dumps(
            report.get("summary", {}),
            indent=2,
            ensure_ascii=False
        ),
        "",
        "PAGES"
    ]

    for page in report.get("crawl", {}).get("pages", []):
        lines += [
            "",
            "-" * 68,
            f"URL: {page.get('url')}",
            f"STATUS: {page.get('status')}",
            f"TITLE: {page.get('title', '')}",
            "TECHNOLOGIES:",
            json.dumps(
                page.get("technologies", []),
                indent=2,
                ensure_ascii=False
            ),
            "FORMS:",
            json.dumps(
                page.get("forms", []),
                indent=2,
                ensure_ascii=False
            ),
            "SECURITY HEADERS:",
            json.dumps(
                page.get("security_headers", []),
                indent=2,
                ensure_ascii=False
            ),
            "COOKIES:",
            json.dumps(
                page.get("cookies", []),
                indent=2,
                ensure_ascii=False
            ),
            "FINDINGS:",
            json.dumps(
                page.get("findings", []),
                indent=2,
                ensure_ascii=False
            ),
            "RESPONSE HEADERS:",
            json.dumps(
                page.get("headers", {}),
                indent=2,
                ensure_ascii=False
            ),
        ]

    lines += [
        "",
        "CRAWL ERRORS",
        json.dumps(
            report.get("crawl", {}).get("errors", []),
            indent=2,
            ensure_ascii=False
        )
    ]

    return "\n".join(lines)


def save_reports(report, directory="reports"):
    os.makedirs(directory, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    json_path = os.path.join(
        directory, f"drump_{stamp}.json"
    )

    txt_path = os.path.join(
        directory, f"drump_{stamp}.txt"
    )

    html_path = os.path.join(
        directory, f"drump_{stamp}.html"
    )

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(
            report,
            f,
            indent=2,
            ensure_ascii=False
        )

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(_flatten(report))

    rows = []

    for page in report.get("crawl", {}).get("pages", []):
        tech = ", ".join(
            t["name"]
            for t in page.get("technologies", [])
        ) or "Non identifiée"

        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td>"
            "<td>{}</td></tr>".format(
                html.escape(str(page.get("url", ""))),
                html.escape(str(page.get("status", ""))),
                html.escape(str(page.get("title", ""))),
                html.escape(tech)
            )
        )

    document = """<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DRUMP Web Inspector Report</title>
<style>
:root{{color-scheme:dark}}
body{{font:15px system-ui;background:#10131b;color:#e8edf5;margin:0;padding:24px}}
main{{max-width:1100px;margin:auto}}
h1{{color:#ff4b55}}
h2{{color:#b77aff}}
small{{color:#9ba7b8}}
.panel{{background:#191f2b;border:1px solid #30394a;
border-radius:12px;padding:18px;margin:16px 0}}
table{{width:100%;border-collapse:collapse}}
td,th{{text-align:left;padding:11px;border-bottom:1px solid #30394a;
overflow-wrap:anywhere}}
th{{color:#55d9ee}}
</style>
</head>
<body>
<main>
<h1>DRUMP WEB INSPECTOR v3.0</h1>
<small>Created by Yohan Hack — passive inspection report</small>

<div class="panel">
<h2>Summary</h2>
<pre>{summary}</pre>
</div>

<div class="panel">
<h2>Scanned Pages</h2>
<table>
<thead>
<tr>
<th>URL</th><th>HTTP</th><th>Titre</th><th>Technologies</th>
</tr>
</thead>
<tbody>{rows}</tbody>
</table>
</div>

<div class="panel">
<h2>Target Information</h2>
<pre>{target}</pre>
</div>

<div class="panel">
<h2>TLS</h2>
<pre>{tls}</pre>
</div>

</main>
</body>
</html>""".format(
        summary=html.escape(json.dumps(
            report.get("summary", {}),
            indent=2,
            ensure_ascii=False
        )),
        rows="".join(rows),
        target=html.escape(json.dumps(
            report.get("target", {}),
            indent=2,
            ensure_ascii=False
        )),
        tls=html.escape(json.dumps(
            report.get("tls", {}),
            indent=2,
            ensure_ascii=False
        ))
    )

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(document)

    return {
        "json": json_path,
        "txt": txt_path,
        "html": html_path
    }
