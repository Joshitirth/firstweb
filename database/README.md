# SQLite login database

This local demo uses Python's built-in SQLite support. The database file is created automatically as `database/users.db` the first time the server starts. Passwords are stored as salted PBKDF2 hashes.

From the project folder, start the app with:

```powershell
python database/server.py
```

Then open <http://localhost:8000>. Use **Create an account** to register, then sign in with that email and password. Keep the server running while using the page.

This is a local learning demo. For a public website, use a production authentication service and HTTPS.
