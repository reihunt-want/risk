import sqlite3
import sys
import io

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

conn = sqlite3.connect(r'C:\Users\pc\Documents\search-engine\UNAIR-Search-Operations-Center\data\unair_search.db', timeout=60)
cursor = conn.cursor()

# Sample 5 rows to understand content
cursor.execute("SELECT id, url, title, substr(content, 1, 500) FROM documents LIMIT 5")
rows = cursor.fetchall()
print('Sample rows:')
for r in rows:
    print('---')
    print('ID:', r[0])
    print('URL:', r[1])
    print('Title:', r[2])
    content = r[3] if r[3] else ''
    print('Content (500 chars):', content[:500])
    print()

# Count total
cursor.execute("SELECT COUNT(*) FROM documents")
total = cursor.fetchone()[0]
print('Total documents:', total)

# Get unique domains sample using Python extraction
cursor.execute("SELECT url FROM documents LIMIT 1000")
urls = cursor.fetchall()
from urllib.parse import urlparse
domains = set()
for (url,) in urls:
    if url:
        p = urlparse(url)
        domains.add(p.netloc)
print('\nSample domains (from first 1000 rows):')
for d in list(sorted(domains))[:30]:
    print(' ', d)

conn.close()
