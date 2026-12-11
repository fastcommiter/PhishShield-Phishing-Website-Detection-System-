PHISHGUARD UPDATED FILES

1. Back up your existing project folder first.
2. Copy the files from this folder into your project, preserving the templates folder.
3. Keep your existing static/style.css and your trained newmodel.pkl in the project root.
4. Keep any other existing templates such as usecases.html. They were not part of the uploaded files and are not replaced here.
5. Open terminal in the project root and activate your virtual environment.
6. Install dependencies:
   pip install -r requirements.txt
7. Run:
   python app.py
8. Open:
   http://127.0.0.1:5000
9. First create an account, then sign in and scan a URL.

DATABASE
- The SQLite database is phishdetector.db in the current working directory.
- Existing scans/cache tables are retained because the schema uses CREATE TABLE IF NOT EXISTS.
- New users are stored with Werkzeug password hashes, never plain-text passwords.

JWT
- The browser login also issues an HttpOnly JWT cookie.
- JSON API endpoints:
  POST /api/auth/register  JSON: {"name":"...","email":"...","password":"..."}
  POST /api/auth/login     JSON: {"email":"...","password":"..."}
  GET  /api/auth/me        Authorization: Bearer <access_token>
- For deployment, set strong FLASK_SECRET_KEY and JWT_SECRET_KEY environment variables,
  enable HTTPS, set JWT_COOKIE_SECURE=True, and enable CSRF protection before exposing it publicly.

IMPORTANT
- The original 30-feature ML pipeline is preserved. Do not replace feature.py or newmodel.pkl with a model trained on a different feature order.
- The old password-less login is replaced. Existing users from the old name/email-only session login do not have passwords; create a new account through Register.
- The original usecases.html and static assets were not uploaded, so keep those existing files in place.
