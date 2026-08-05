import sqlite3

conn = sqlite3.connect(r'C:\Users\pc\Documents\search-engine\UNAIR-Search-Operations-Center\data\unair_search.db', timeout=60)
cursor = conn.cursor()

# Get tables quickly
cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = cursor.fetchall()
print('Tables:', [t[0] for t in tables])

# Just get column info (fast, no full scan)
for t in tables:
    cursor.execute(f'PRAGMA table_info({t[0]})')
    cols = cursor.fetchall()
    print(f'\nTable: {t[0]}')
    for c in cols:
        print(f'  col: {c[1]} type: {c[2]}')

conn.close()
print('Done.')
