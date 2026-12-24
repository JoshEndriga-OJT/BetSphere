import getpass
import sys
import server

server.init_db()
email = input('Administrator email: ').strip().lower()
name = input('Administrator name: ').strip()
password = getpass.getpass('Administrator password (8+ chars): ')
if '@' not in email or not name or len(password) < 8:
    raise SystemExit('Valid email, name, and password of at least 8 characters are required.')
with server.db() as con:
    try:
        con.execute('INSERT INTO users(email,name,password_hash,role) VALUES(?,?,?,?)', (email, name, server.password_hash(password), 'admin'))
    except Exception as exc:
        raise SystemExit(f'Could not create administrator: {exc}')
print('Administrator created. Start the server with: python server.py')
