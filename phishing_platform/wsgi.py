"""
WSGI entry point for production servers (e.g. gunicorn on Render).

`python run.py` only initializes the database and trains models inside its
`if __name__ == '__main__'` block. A WSGI server (gunicorn) imports the `app`
object directly and never runs that block, so we run the one-time setup here,
at import time, before the first request is served.
"""

from run import app, initialize_database, train_models_if_needed

# Ensure DB tables, column migrations, the default admin user, and the ML
# model files all exist before gunicorn starts serving requests.
initialize_database()
train_models_if_needed()

if __name__ == "__main__":
    # Lets you run `python wsgi.py` for a quick local check; gunicorn ignores this.
    app.run(host="0.0.0.0", port=5000)
