
# DRUMP v3.0 — bounded same-origin crawler
import time
import urllib.parse

from core import inspect_page, normalize_url


def origin(url):
    p = urllib.parse.urlsplit(url)
    return (
        p.scheme.lower(),
        (p.hostname or "").lower(),
        p.port or (443 if p.scheme == "https" else 80)
    )


def crawl_site(start_url, max_pages=10, max_depth=2):
    start_url = normalize_url(start_url)
    start_origin = origin(start_url)
    host = start_origin[1]

    queue = [(start_url, 0)]
    seen = set()
    pages = []
    errors = []

    while queue and len(pages) < max_pages:
        url, depth = queue.pop(0)
        url = normalize_url(url)
        p = urllib.parse.urlsplit(url)

        # Même origine uniquement.
        if origin(url) != start_origin:
            continue

        if p.path.lower().endswith((
            ".jpg", ".jpeg", ".png", ".gif", ".webp",
            ".svg", ".pdf", ".zip", ".mp4", ".mp3",
            ".css", ".ico"
        )):
            continue

        clean = urllib.parse.urlunsplit((
            p.scheme, p.netloc, p.path or "/", p.query, ""
        ))

        if clean in seen:
            continue

        seen.add(clean)

        try:
            page = inspect_page(clean, host)
            pages.append(page)

            print(
                f"\033[1;32m[✓]\033[0m "
                f"[{len(pages)}/{max_pages}] "
                f"{page['status']} {page['url']}"
            )

            if depth < max_depth:
                for link in page.get("links", []):
                    if origin(link) == start_origin:
                        lp = urllib.parse.urlsplit(link)

                        candidate = urllib.parse.urlunsplit((
                            lp.scheme, lp.netloc,
                            lp.path or "/", lp.query, ""
                        ))

                        if candidate not in seen:
                            queue.append((candidate, depth + 1))

            time.sleep(0.15)

        except Exception as exc:
            errors.append({
                "url": clean,
                "error": str(exc)
            })

            print(
                f"\033[1;33m[!]\033[0m "
                f"{clean} — {exc}"
            )

    return {
        "pages": pages,
        "errors": errors
    }
