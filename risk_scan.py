import sqlite3
import re
import sys
import io
import json
from urllib.parse import urlparse

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

conn = sqlite3.connect(
    r'C:\Users\pc\Documents\search-engine\UNAIR-Search-Operations-Center\data\unair_search.db',
    timeout=120
)
conn.row_factory = sqlite3.Row
cursor = conn.cursor()

# ════════════════════════════════════════════════════════════════════════════════
# CONTEXT-AWARE FILTER FUNCTIONS
# Digunakan untuk menolak false positive berdasarkan teks di sekitar match
# ════════════════════════════════════════════════════════════════════════════════

# Konteks "narahubung" — nomor yang diterbitkan sebagai info kontak publik
CONTACT_CTX = re.compile(
    r'(?i)\b(?:'
    r'narahubung|contact\s*person|cp\b|hubungi|whatsapp|wa\b|'
    r'telp\.?|telepon|telephone|sekretariat|panitia|'
    r'konfirmasi|pendaftaran|registrasi|informasi|info\b|'
    r'kontak|contact\s*us|reach\s*us|call\s*us'
    r')\b'
)

# Konteks meeting/zoom — password yang sengaja dipublish untuk peserta
# Kata kunci diperluas + window 300 char untuk jarak lebih jauh
MEETING_CTX = re.compile(
    r'(?i)\b(?:'
    r'zoom|meet(?:ing)?|webinar|video\s*call|ruang\s*virtual|'
    r'google\s*meet|ms\s*teams|microsoft\s*teams|teams|jitsi|skype|hangout|'
    r'id\s*rapat|meeting\s*id|tautan\s*(?:rapat|meeting)|link\s*(?:rapat|meeting)|'
    r'bergabung|join\s*(?:the\s*)?meeting|kode\s*rapat|room\s*code'
    r')\b'
)

# Cek level dokumen: jika SELURUH dokumen membahas meeting/webinar,
# maka password di dalamnya kemungkinan besar adalah password meeting (FP).
# Ini lebih efektif daripada cek posisi saja karena password bisa jauh dari kata "zoom".
DOC_MEETING_RE = re.compile(
    r'(?i)\b(?:'
    r'zoom|google\s*meet|ms\s*teams|microsoft\s*teams|webinar|video\s*conference|'
    r'id\s*rapat|meeting\s*id|tautan\s*(?:rapat|meeting)|link\s*meeting|'
    r'bergabung\s*(?:ke\s*)?rapat|join\s*(?:the\s*)?meeting|room\s*code'
    r')\b'
)

# Konteks pembayaran institusi — rekening universitas yang sengaja dipublish
PAYMENT_CTX = re.compile(
    r'(?i)\b(?:'
    r'pembayaran|payment|transfer|konfirmasi\s*pembayaran|'
    r'uang\s*kuliah|biaya\s*pendidikan|spp|ukt|'
    r'a\.n\.|atas\s*nama\s*(?:universitas|unair|rektor|bendahara)'
    r')\b'
)

def get_ctx(text: str, start: int, end: int, window: int = 300) -> str:
    """Window diperluas menjadi 300 char agar konteks meeting yang berjauhan tertangkap."""
    return text[max(0, start - window): min(len(text), end + window)]

def is_contact_ctx(text, start, end) -> bool:
    return bool(CONTACT_CTX.search(get_ctx(text, start, end)))

def is_meeting_ctx(text, start, end) -> bool:
    return bool(MEETING_CTX.search(get_ctx(text, start, end)))

def is_payment_ctx(text, start, end) -> bool:
    return bool(PAYMENT_CTX.search(get_ctx(text, start, end)))


# ════════════════════════════════════════════════════════════════════════════════
# VALIDATORS
# ════════════════════════════════════════════════════════════════════════════════

def is_valid_nik(s: str) -> bool:
    """Validasi struktur NIK Indonesia (16 digit)."""
    if not re.fullmatch(r'\d{16}', s):
        return False
    prov = int(s[0:2])
    tgl  = int(s[6:8])
    bln  = int(s[8:10])
    if not (11 <= prov <= 96):
        return False
    tgl_eff = tgl - 40 if tgl > 40 else tgl
    if not (1 <= tgl_eff <= 31):
        return False
    if not (1 <= bln <= 12):
        return False
    return True

def luhn_check(s: str) -> bool:
    """Validasi nomor kartu kredit dengan algoritma Luhn."""
    digits = [int(c) for c in s if c.isdigit()]
    if len(digits) < 13:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0

UNAIR_EMAIL_RE = re.compile(r'@(?:[\w\-]+\.)*unair\.ac\.id$', re.I)

def is_external_email(email: str) -> bool:
    """True jika email BUKAN email resmi unair — email luar lebih perlu diperhatikan."""
    return not bool(UNAIR_EMAIL_RE.search(email))

def is_realistic_nim(s: str) -> bool:
    """NIM UNAIR umumnya 10-12 digit, format: XXYYZZZZ0000."""
    return re.fullmatch(r'\d{10,12}', s) is not None

def is_realistic_nip(s: str) -> bool:
    """NIP PNS Indonesia: tepat 18 digit."""
    return re.fullmatch(r'\d{18}', s) is not None


# ════════════════════════════════════════════════════════════════════════════════
# POLA RISIKO
# Format: (regex_pattern, label, validator_fn | None)
# validator_fn(value) -> bool: True = lolos (valid risiko), False = skip (FP)
# ════════════════════════════════════════════════════════════════════════════════

RISK_PATTERNS: dict[str, list] = {

    'credentials': [
        # Credential dalam URL query param — paling serius
        (
            r'(?i)[?&](?:password|passwd|pwd|pass)\s*=\s*([^&\s]{4,})',
            'Password in URL Query',
            None
        ),
        # Password disertai nilai aktual — BUKAN hanya label form
        # Require separator = atau :, minimal 5 char agar tidak menangkap "pass: ok"
        (
            r'(?i)\b(?:password|passwd|pwd)\s*[=:]\s*(?!\s{0,3}(?:anda|kami|kamu|harus|minimal|terdiri|berisi|antara|adalah|yang|baru|lama|sandi|keamanan|hint|\d+\s*karakter))(\S{5,})',
            'Raw Password Exposed',
            None
            # Note: context filter untuk Zoom diterapkan di scan loop
        ),
        # "Kata sandi Anda adalah X" atau "Password anda: X"
        (
            r'(?i)(?:password|kata\s*sandi)\s+(?:anda|kamu)\s*(?:adalah|ialah|:)\s*(\S{4,})',
            'Password Disclosed in Sentence',
            None
        ),
        # Default credential yang bocor di halaman dokumentasi
        (
            r'(?i)\bdefault\s+(?:password|passwd|login)\s*[=:]\s*(\S{3,})',
            'Default Credential Exposed',
            None
        ),
    ],

    'tokens': [
        # JWT — sangat spesifik (eyJ + dua titik = header.payload.signature)
        (
            r'(?<![A-Za-z0-9_\-])(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*)',
            'JWT Token',
            None
        ),
        # API Key dengan keyword eksplisit (bukan sekedar "key=")
        (
            r'(?i)\bapi[_\-]?key\s*[=:]\s*([A-Za-z0-9_\-\.]{20,})',
            'API Key',
            None
        ),
        # Access/Auth token — keyword sangat spesifik
        (
            r'(?i)\b(?:access[_\-]?token|auth[_\-]?token|authorization[_\-]?token)\s*[=:]\s*([A-Za-z0-9_\-\.]{20,})',
            'Access/Auth Token',
            None
        ),
        # Client/App secret
        (
            r'(?i)\b(?:client[_\-]?secret|app[_\-]?secret|secret[_\-]?key)\s*[=:]\s*([A-Za-z0-9_\-\.]{20,})',
            'Secret Key',
            None
        ),
        # Bearer token (biasanya muncul di halaman API docs yang terindeks)
        (
            r'(?i)\bBearer\s+([A-Za-z0-9_\-\.]{20,})',
            'Bearer Token',
            None
        ),
        # Reset token di URL
        (
            r'(?i)[?&](?:reset[_\-]?(?:password[_\-]?)?)?token\s*=\s*([A-Za-z0-9_\-\.]{30,})',
            'Reset/Auth Token in URL',
            None
        ),
    ],

    'personal_info': [
        # Email NON-UNAIR (eksternal) — lebih perlu diperhatikan
        (
            r'\b([a-zA-Z0-9._%+\-]{3,}@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,6})\b',
            'External Email Address',
            is_external_email
            # Context filter untuk narahubung diterapkan di scan loop
        ),
        # Nomor HP Indonesia — context filter untuk narahubung di scan loop
        (
            r'\b((?:\+62|0)8\d{8,11})\b',
            'Indonesian Phone Number',
            None
        ),
        # NIK: 16 digit dengan validasi struktur (kode wilayah, tanggal, bulan)
        (
            r'\b(\d{16})\b',
            'NIK (National ID)',
            is_valid_nik
        ),
        # NIM / NIP / NRP DIHAPUS:
        # Nomor identitas mahasiswa/pegawai yang muncul sendiri (tanpa data sensitif lain)
        # dianggap tidak berbahaya — sering muncul di halaman skripsi, profil akademik, dll.
        # Tanggal lahir dalam konteks yang jelas
        (
            r'(?i)\b(?:tanggal\s+lahir|tgl\.?\s*lahir|date\s+of\s+birth|dob)\s*[=:]\s*(\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4})',
            'Date of Birth',
            None
        ),
    ],

    'financial': [
        # Nomor kartu kredit dengan validasi Luhn
        (
            r'\b(4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\b',
            'Credit Card Number',
            luhn_check
        ),
        # Nomor rekening bank — context filter untuk rekening institusi di scan loop
        # Ini MEMANG SENSITIF: bisa digunakan untuk fraud, penipuan transfer, dll.
        (
            r'(?i)\b(?:no\.?\s*rekening|nomor\s+rekening)\s*[=:.]?\s*([\d\s\-]{8,25})',
            'Bank Account Number',
            None
        ),
        # CVV/CVC — sangat spesifik
        (
            r'(?i)\bCVV\s*[=:]\s*(\d{3,4})\b',
            'CVV/CVC Code',
            None
        ),
    ],

    'session': [
        # PHPSESSID / JSESSIONID — sangat spesifik, hampir tidak ada FP
        (
            r'PHPSESSID\s*=\s*([A-Za-z0-9]{20,})',
            'PHP Session ID',
            None
        ),
        (
            r'JSESSIONID\s*=\s*([A-Za-z0-9]{20,})',
            'Java Session ID',
            None
        ),
        # Session ID generic — min 24 char untuk mengurangi FP
        (
            r'(?i)\bsession[_\-]?id\s*[=:]\s*([A-Za-z0-9_\-]{24,})',
            'Session ID',
            None
        ),
        # Set-Cookie header yang terindeks
        (
            r'(?i)Set-Cookie\s*:\s*([A-Za-z0-9_\-=;,\s\.]{20,})',
            'Cookie Header in Content',
            None
        ),
    ]
}


def extract_domain(url: str) -> str:
    try:
        return urlparse(url).netloc or 'unknown'
    except Exception:
        return 'unknown'


# ════════════════════════════════════════════════════════════════════════════════
# SCAN UTAMA — setiap field (url/title/content) discan TERPISAH
# sehingga kita tahu DIMANA risiko ditemukan
# ════════════════════════════════════════════════════════════════════════════════
print("Starting risk scan v3 (source-tracking, context-aware)...", flush=True)

risk_by_category  = {k: 0 for k in RISK_PATTERNS}
risky_docs        = []
domain_risk_count = {}
unique_domains    = set()
total_scanned     = 0
BATCH             = 5000

cursor.execute(
    "SELECT id, url, title, content, kode_fakultas, nama_unit, kategori, "
    "published_at, updated_at FROM documents"
)

while True:
    rows = cursor.fetchmany(BATCH)
    if not rows:
        break

    for row in rows:
        total_scanned += 1
        url     = row['url']     or ''
        title   = row['title']   or ''
        content = (row['content'] or '')[:4000]
        domain  = extract_domain(url)
        unique_domains.add(domain)

        # Cek level dokumen: apakah dokumen ini membahas meeting/webinar?
        # Jika ya, semua password di dalamnya kemungkinan besar adalah meeting password.
        _doc_full = url + ' ' + title + ' ' + content
        is_meeting_doc = bool(DOC_MEETING_RE.search(_doc_full))

        # Scan tiap field secara terpisah → catat source
        FIELDS = [
            ('url',     url),
            ('title',   title),
            ('content', content),
        ]

        found: dict[str, list] = {}

        for field_name, field_text in FIELDS:
            if not field_text.strip():
                continue

            for cat, patterns in RISK_PATTERNS.items():
                for (pat, label, validator) in patterns:
                    for m in re.finditer(pat, field_text):
                        # Ambil captured group jika ada, else full match
                        value = (
                            m.group(1)
                            if m.lastindex and m.lastindex >= 1
                            else m.group(0)
                        ).strip()

                        if not value:
                            continue

                        # ── Validator struktural ──
                        if validator is not None and not validator(value):
                            continue

                        # ── Context filters ──

                        # Nomor HP dekat konteks narahubung → skip (FP)
                        if label == 'Indonesian Phone Number':
                            if is_contact_ctx(field_text, m.start(), m.end()):
                                continue

                        # Password → skip jika:
                        # (a) dekat kata zoom/meeting dalam field ini (position check), ATAU
                        # (b) dokumen secara keseluruhan membahas meeting/webinar (doc-level check)
                        if label in ('Raw Password Exposed', 'Password Disclosed in Sentence',
                                     'Password in URL Query'):
                            if is_meeting_ctx(field_text, m.start(), m.end()) or is_meeting_doc:
                                continue

                        # Rekening dekat konteks pembayaran institusi → skip (gray area FP)
                        if label == 'Bank Account Number':
                            if is_payment_ctx(field_text, m.start(), m.end()):
                                continue

                        # Email dekat konteks narahubung → skip (kontak publik intentional)
                        if label == 'External Email Address':
                            if is_contact_ctx(field_text, m.start(), m.end()):
                                continue

                        found.setdefault(cat, []).append({
                            'type':   label,
                            'sample': value[:200],
                            'source': field_name,   # ← BARU: url / title / content
                        })
                        break  # satu match per (cat, pat, field) per dokumen

        if not found:
            continue

        # ── De-duplikasi per (source, type, sample_prefix) ──
        deduped: dict[str, list] = {}
        for cat, items in found.items():
            seen: set = set()
            for item in items:
                key = (item['source'], item['type'], item['sample'][:40])
                if key not in seen:
                    seen.add(key)
                    deduped.setdefault(cat, []).append(item)
                    if len(deduped[cat]) >= 6:  # max 6 item per category per doc
                        break

        for cat in deduped:
            risk_by_category[cat] += 1

        if domain not in domain_risk_count:
            domain_risk_count[domain] = {'total': 0, 'categories': set()}
        domain_risk_count[domain]['total'] += 1
        for cat in deduped:
            domain_risk_count[domain]['categories'].add(cat)

        # ── Ringkasan sumber per category ──
        # Format: {"url": {"credentials": 1}, "content": {"personal_info": 3}}
        source_summary: dict = {}
        for cat, items in deduped.items():
            for item in items:
                src = item['source']
                source_summary.setdefault(src, {})
                source_summary[src][cat] = source_summary[src].get(cat, 0) + 1

        risky_docs.append({
            'id':             row['id'],
            'url':            url,
            'domain':         domain,
            'kode_fakultas':  row['kode_fakultas'],
            'nama_unit':      row['nama_unit'],
            'kategori':       row['kategori'],
            'published_at':   row['published_at'],
            'updated_at':     row['updated_at'],
            'risks':          {cat: items for cat, items in deduped.items()},
            'source_summary': source_summary,  # ← BARU
        })

    if total_scanned % 50000 == 0:
        print(f"  Scanned {total_scanned:,}... risky: {len(risky_docs):,}", flush=True)

# ── Laporan ──────────────────────────────────────────────────────────────────
print(f"\n{'='*60}")
print(f"Total scanned          : {total_scanned:,}")
print(f"Risky documents        : {len(risky_docs):,}")
print(f"Unique domains (all)   : {len(unique_domains):,}")
print(f"Unique domains (risky) : {len(domain_risk_count):,}")
print(f"\nRisk by category:")
for cat, cnt in risk_by_category.items():
    print(f"  {cat:25s}: {cnt:,}")

print(f"\nTop 20 risky domains:")
for d, v in sorted(domain_risk_count.items(), key=lambda x: x[1]['total'], reverse=True)[:20]:
    print(f"  {d}: {v['total']:,} — {sorted(v['categories'])}")

# ── Simpan hasil ─────────────────────────────────────────────────────────────
results = {
    'total_scanned':              total_scanned,
    'total_risky':                len(risky_docs),
    'total_unique_domains':       len(unique_domains),
    'total_unique_risky_domains': len(domain_risk_count),
    'risk_by_category':           risk_by_category,
    'domain_risks': {
        k: {'total': v['total'], 'categories': list(v['categories'])}
        for k, v in domain_risk_count.items()
    },
    'risky_docs': risky_docs
}

with open('risk_results.json', 'w', encoding='utf-8') as f:
    json.dump(results, f, ensure_ascii=False, indent=2)

print("\nResults saved to risk_results.json")
conn.close()
