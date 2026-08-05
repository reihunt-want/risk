# Dashboard API Server for Data Leak Risk Detection
# Run: python -X utf8 api_server.py

import json, os, sys, io, threading, time
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import urllib.request

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
RESULTS_FILE = os.path.join(BASE_DIR, 'risk_results.json')

# ── DATA LOADED ONCE AT STARTUP ──────────────────────────────────────────────
print("Loading risk_results.json …", flush=True)
t0 = time.time()
with open(RESULTS_FILE, 'r', encoding='utf-8') as f:
    RAW = json.load(f)
print(f"Loaded in {time.time()-t0:.1f}s  ({RAW['total_risky']} risky docs)", flush=True)

SUMMARY = {
    'total_documents':          RAW.get('total_scanned', 0),
    'total_risky':              RAW.get('total_risky', 0),
    'total_unique_domains':     RAW.get('total_unique_domains', 0),
    'total_unique_risky_domains': RAW.get('total_unique_risky_domains', 0),
    'risk_by_category':         RAW.get('risk_by_category', {}),
}

RISKY_DOCS    = RAW.get('risky_docs', [])
DOMAIN_RISKS  = RAW.get('domain_risks', {})

# Pre-build indices
_by_domain  = {}   # domain -> [doc_index, ...]
_by_cat     = {}   # cat    -> [doc_index, ...]

for idx, doc in enumerate(RISKY_DOCS):
    dom = doc.get('domain', '')
    _by_domain.setdefault(dom, []).append(idx)
    for cat in (doc.get('risks') or {}):
        _by_cat.setdefault(cat, []).append(idx)

print(f"Indices built. Unique domains: {len(_by_domain)}", flush=True)

# ── DOMAIN STATUS CACHE ───────────────────────────────────────────────────────
_status: dict[str, str] = {}
_status_lock = threading.Lock()

def check_domain(domain: str) -> str:
    with _status_lock:
        if domain in _status:
            return _status[domain]
    result = 'inactive'
    for scheme in ('https', 'http'):
        try:
            req = urllib.request.Request(
                f'{scheme}://{domain}',
                headers={'User-Agent': 'Mozilla/5.0 RiskBot/1.0'}
            )
            with urllib.request.urlopen(req, timeout=6) as r:
                result = 'active' if r.status < 400 else 'inactive'
            break
        except Exception:
            pass
    with _status_lock:
        _status[domain] = result
    return result

# ── HTTP HANDLER ──────────────────────────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass  # silence

    def cors(self):
        self.send_header('Access-Control-Allow-Origin',  '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')

    def do_OPTIONS(self):
        self.send_response(200)
        self.cors()
        self.end_headers()

    def json_resp(self, data, code=200):
        body = json.dumps(data, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.cors()
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlparse(self.path)
        path, qs = p.path, parse_qs(p.query)

        routes = {
            '/api/summary':       self.r_summary,
            '/api/domains':       self.r_domains,
            '/api/documents':     self.r_documents,
            '/api/domain-status': self.r_domain_status,
            '/api/check-status':  self.r_trigger_check,
            '/api/status-cache':  self.r_status_cache,
            '/health':            lambda _: self.json_resp({'ok': True}),
        }
        fn = routes.get(path)
        if fn:
            fn(qs)
        else:
            self.json_resp({'error': 'not found'}, 404)

    # ── SUMMARY ──
    def r_summary(self, _):
        self.json_resp(SUMMARY)

    # ── DOMAINS ──
    def r_domains(self, qs):
        limit  = int(qs.get('limit',  ['200'])[0])
        offset = int(qs.get('offset', ['0'])[0])

        with _status_lock:
            snap = dict(_status)

        rows = []
        for dom, info in DOMAIN_RISKS.items():
            rows.append({
                'domain':          dom,
                'total_risky_docs': info['total'],
                'categories':      info['categories'],
                'status':          snap.get(dom, 'unknown'),
            })

        # Sort: active → unknown → inactive, then by count desc
        order = {'active': 0, 'unknown': 1, 'inactive': 2}
        rows.sort(key=lambda x: (order.get(x['status'], 1), -x['total_risky_docs']))

        self.json_resp({
            'total':   len(rows),
            'domains': rows[offset:offset+limit],
        })

    # ── DOCUMENTS ──
    def r_documents(self, qs):
        dom_f  = qs.get('domain',   [None])[0]
        cat_f  = qs.get('category', [None])[0]
        q      = qs.get('q',        [''])[0].lower()
        limit  = int(qs.get('limit',  ['100'])[0])
        offset = int(qs.get('offset', ['0'])[0])

        # Start with candidate index
        if dom_f and cat_f:
            dom_set = set(_by_domain.get(dom_f, []))
            cat_set = set(_by_cat.get(cat_f, []))
            candidates = list(dom_set & cat_set)
        elif dom_f:
            candidates = _by_domain.get(dom_f, [])
        elif cat_f:
            candidates = _by_cat.get(cat_f, [])
        else:
            candidates = range(len(RISKY_DOCS))

        if q:
            results = [
                RISKY_DOCS[i] for i in candidates
                if q in (RISKY_DOCS[i].get('url', '') + RISKY_DOCS[i].get('domain', '')).lower()
            ]
        else:
            results = [RISKY_DOCS[i] for i in candidates]

        self.json_resp({
            'total':     len(results),
            'documents': results[offset:offset+limit],
        })

    # ── DOMAIN STATUS (single) ──
    def r_domain_status(self, qs):
        dom = qs.get('domain', [None])[0]
        if not dom:
            self.json_resp({'error': 'domain param required'}, 400)
            return
        status = check_domain(dom)
        self.json_resp({'domain': dom, 'status': status})

    # ── TRIGGER BULK CHECK ──
    def r_trigger_check(self, _):
        domains = list(DOMAIN_RISKS.keys())

        def run():
            with_threads = []
            for dom in domains:
                t = threading.Thread(target=check_domain, args=(dom,), daemon=True)
                t.start()
                with_threads.append(t)
                if len(with_threads) >= 10:          # max 10 concurrent
                    for x in with_threads: x.join()
                    with_threads = []
            for x in with_threads: x.join()

        threading.Thread(target=run, daemon=True).start()
        self.json_resp({'message': f'Checking {len(domains)} domains', 'total_domains': len(domains)})

    # ── STATUS CACHE ──
    def r_status_cache(self, _):
        with _status_lock:
            snap = dict(_status)
        self.json_resp({'cache': snap, 'total': len(snap)})


# ── MAIN ─────────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    port = 8765
    server = HTTPServer(('0.0.0.0', port), Handler)
    print(f"Dashboard API → http://localhost:{port}", flush=True)
    server.serve_forever()
