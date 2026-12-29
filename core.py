
# DRUMP v3.0 — HTTP, HTML, TLS and fingerprint engine
import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

USER_AGENT = "DRUMP-WebInspector/3.0 (+passive-audit)"
TIMEOUT = 12
MAX_BODY = 2 * 1024 * 1024

def normalize_url(url):
    p = urllib.parse.urlsplit(url.strip())
    if not p.scheme:
        url = "https://" + url
        p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("URL invalide : HTTP/HTTPS et hostname requis.")
    if p.username or p.password:
        raise ValueError("Les identifiants intégrés dans l'URL sont refusés.")
    if p.port and not (1 <= p.port <= 65535):
        raise ValueError("Port invalide.")
    path = p.path or "/"
    return urllib.parse.urlunsplit((p.scheme, p.netloc, path, p.query, ""))

def resolve_target(url):
    url = normalize_url(url)
    p = urllib.parse.urlsplit(url)
    port = p.port or (443 if p.scheme == "https" else 80)
    infos = socket.getaddrinfo(p.hostname, port, type=socket.SOCK_STREAM)
    ips = sorted({x[4][0] for x in infos})
    if not ips:
        raise RuntimeError("Résolution DNS impossible.")
    return {
        "url": url, "scheme": p.scheme, "host": p.hostname,
        "port": port, "ips": ips,
        "network_scope": "local/private" if any(
            not ipaddress.ip_address(x).is_global for x in ips
        ) else "public"
    }

class SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Autorise les redirections uniquement vers le même hostname."""
    def __init__(self, original_host):
        self.original_host = original_host.lower()
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        p = urllib.parse.urlsplit(newurl)
        if not p.hostname or p.hostname.lower() != self.original_host:
            raise urllib.error.HTTPError(
                newurl, code, "Redirection hors hostname bloquée", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)

class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self._in_title = "", False
        self.meta, self.forms, self.links = [], [], []
        self.scripts, self.styles, self.images = [], [], []
        self.form = None
        self.inline_script = False
        self.inline_js = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        if tag == "meta":
            self.meta.append({
                "name": a.get("name") or a.get("property") or a.get("http-equiv") or "",
                "content": a.get("content", "")
            })
        if tag == "form":
            self.form = {
                "id": a.get("id", ""), "class": a.get("class", ""),
                "method": (a.get("method") or "GET").upper(),
                "action": a.get("action", ""),
                "enctype": a.get("enctype", "application/x-www-form-urlencoded"),
                "fields": []
            }
            self.forms.append(self.form)
        if self.form is not None and tag in ("input", "textarea", "select", "button"):
            self.form["fields"].append({
                "tag": tag, "id": a.get("id", ""), "name": a.get("name", ""),
                "type": a.get("type", tag), "required": "required" in a,
                "placeholder": a.get("placeholder", ""),
                "maxlength": a.get("maxlength", ""),
                "autocomplete": a.get("autocomplete", ""),
                "pattern": a.get("pattern", "")
            })
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        if tag == "script":
            self.inline_script = not bool(a.get("src"))
            if a.get("src"):
                self.scripts.append(a["src"])
        if tag == "link" and a.get("href"):
            if "stylesheet" in a.get("rel", "").lower():
                self.styles.append(a["href"])
        if tag == "img" and a.get("src"):
            self.images.append(a["src"])

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag == "form":
            self.form = None
        if tag == "script":
            self.inline_script = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self.inline_script and data.strip():
            self.inline_js.append(data)

def request_page(url, original_host):
    handler = SafeRedirect(original_host)
    opener = urllib.request.build_opener(handler)
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"
    }, method="GET")
    try:
        response = opener.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        headers = response.headers
        body = response.read(MAX_BODY + 1)
        truncated = len(body) > MAX_BODY
        body = body[:MAX_BODY]
        charset = headers.get_content_charset() or "utf-8"
        content_type = headers.get("Content-Type", "")
        text = body.decode(charset, errors="replace")
        return {
            "url": response.geturl(),
            "status": getattr(response, "status", response.getcode()),
            "headers": {k: v for k, v in headers.items()},
            "content_type": content_type,
            "body": text,
            "truncated": truncated,
            "bytes_read": len(body)
        }

def tls_report(host, port):
    result = {"status": "unknown"}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as sock:
                cert = sock.getpeercert()
                result = {
                    "status": "verified",
                    "protocol": sock.version(),
                    "cipher": sock.cipher()[0] if sock.cipher() else None,
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                }
    except ssl.SSLCertVerificationError as exc:
        result = {"status": "verification_failed", "error": str(exc)}
    except Exception as exc:
        result = {"status": "error", "error": str(exc)}
    return result

def analyze_page(url, response):
    headers = response["headers"]
    parser = PageParser()
    parser.feed(response["body"])
    base = response["url"]
    findings, technologies = [], []

    def header(name):
        return next((v for k, v in headers.items() if k.lower() == name.lower()), "")

    server = header("Server")
    powered = header("X-Powered-By")
    for label, pattern, source in [
        ("PHP", r"PHP[/ ]([\d.]+)", powered),
        ("Apache", r"Apache(?:/([\d.]+))?", server),
        ("Nginx", r"nginx(?:/([\d.]+))?", server),
        ("LiteSpeed", r"LiteSpeed", server),
        ("Express", r"Express", server + " " + powered),
        ("ASP.NET", r"ASP\.NET(?:[/ ]([\d.]+))?", powered),
    ]:
        m = re.search(pattern, source, re.I)
        if m:
            technologies.append({
                "name": label, "version": m.group(1) if m.lastindex and m.group(1) else None,
                "confidence": "high", "evidence": source,
                "basis": "HTTP response header"
            })

    html = response["body"].lower()
    signatures = {
        "WordPress": ["wp-content/", "wp-includes/"],
        "Drupal": ["drupal-settings-json", "/sites/default/files/"],
        "Joomla": ["/media/system/js/"],
        "Next.js": ["_next/static/", "__next_data__"],
        "React": ["react-dom", "__react"],
        "Vue.js": ["vue.js", "__vue__"],
        "Angular": ["ng-version="],
        "Laravel": ["laravel_session"],
        "jQuery": ["jquery.min.js", "jquery.js"],
        "Bootstrap": ["bootstrap.min.css"]
    }
    for name, markers in signatures.items():
        found = [m for m in markers if m in html]
        if found:
            technologies.append({
                "name": name, "version": None, "confidence": "medium",
                "evidence": found, "basis": "HTML fingerprint"
            })

    security_headers = [
        ("Strict-Transport-Security", "HSTS"),
        ("Content-Security-Policy", "CSP"),
        ("X-Content-Type-Options", "MIME sniffing protection"),
        ("X-Frame-Options", "Clickjacking protection"),
        ("Referrer-Policy", "Referrer policy"),
        ("Permissions-Policy", "Permissions policy")
    ]
    security = []
    for name, label in security_headers:
        present = bool(header(name))
        security.append({"header": name, "label": label, "present": present})
        if not present:
            findings.append({
                "type": "configuration_observation",
                "title": f"Header {name} non observé",
                "severity": "info",
                "confidence": "high",
                "evidence": f"Header {name} is absent from this response.",
                "recommendation": "Evaluate whether this header is relevant to this application."
            })

    cookies = []
    raw_cookies = [v for k, v in headers.items() if k.lower() == "set-cookie"]
    for raw in raw_cookies:
        name = raw.split("=", 1)[0].strip()
        low = raw.lower()
        cookies.append({
            "name": name,
            "secure": bool(re.search(r"(?:^|;)\s*secure(?:;|$)", low)),
            "httponly": bool(re.search(r"(?:^|;)\s*httponly(?:;|$)", low)),
            "samesite": re.search(r"(?:^|;)\s*samesite=([^;]+)", raw, re.I).group(1)
                        if re.search(r"(?:^|;)\s*samesite=([^;]+)", raw, re.I) else None
        })

    forms = []
    for form in parser.forms:
        form["action_resolved"] = urllib.parse.urljoin(base, form["action"] or base)
        forms.append(form)

    def absolute(values):
        return list(dict.fromkeys(urllib.parse.urljoin(base, x) for x in values))

    route_hints = set()
    for js in parser.inline_js:
        for match in re.findall(r"""["'](/(?:api|auth|login|users?|v\d+)[^"' ]*)["']""", js, re.I):
            route_hints.add(match)

    return {
        "url": base,
        "status": response["status"],
        "content_type": response["content_type"],
        "bytes_read": response["bytes_read"],
        "body_truncated": response["truncated"],
        "title": " ".join(parser.title.split()),
        "meta": parser.meta[:80],
        "headers": headers,
        "technologies": technologies,
        "security_headers": security,
        "cookies": cookies,
        "forms": forms,
        "links": absolute(parser.links),
        "scripts": absolute(parser.scripts),
        "stylesheets": absolute(parser.styles),
        "images": absolute(parser.images),
        "route_hints": sorted(route_hints),
        "findings": findings
    }

def inspect_page(url, original_host):
    response = request_page(url, original_host)
    if "text/html" not in response["content_type"].lower():
        return {
            "url": response["url"], "status": response["status"],
            "content_type": response["content_type"],
            "note": "Ressource non HTML : analyse du document ignorée.",
            "headers": response["headers"], "forms": [], "links": [],
            "scripts": [], "stylesheets": [], "images": [],
            "technologies": [], "security_headers": [], "cookies": [],
            "route_hints": [], "findings": []
        }
    return analyze_page(url, response)
