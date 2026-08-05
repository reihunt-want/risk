import sqlite3

conn = sqlite3.connect(r'C:\Users\pc\Documents\search-engine\UNAIR-Search-Operations-Center\data\unair_search.db')
cursor = conn.cursor()
cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = cursor.fetchall()
print('Tables:', tables)
for t in tables:
    cursor.execute(f'PRAGMA table_info({t[0]})')
    cols = cursor.fetchall()
    print(f'\nTable {t[0]} columns:')
    for c in cols:
        print(' ', c)
    cursor.execute(f'SELECT COUNT(*) FROM {t[0]}')
    count = cursor.fetchone()
    print(f'  Row count: {count[0]}')
conn.close()
