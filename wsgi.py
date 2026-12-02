"""WSGI entry point for production servers (gunicorn/waitress).

Importing this module creates the database schema, applies the lightweight
migrations, and runs the startup self-checks once, before the first request.
Keeping this out of ``app.py`` means importing the app for tests or tooling
does not touch the database.
"""

from app import app, init_db, startup_self_check

init_db()
startup_self_check()

# Gunicorn looks for a module-level ``app`` callable.
application = app

if __name__ == "__main__":
    app.run()
