# LocalPulse (Python / Flask)

Community marketing and local deals hub for small businesses, built with Flask 3, Gunicorn, and PostgreSQL (`app.py` + `requirements.txt`).

## Local Setup
1. `python -m venv .venv && source .venv/bin/activate` (Windows: `.venv\Scripts\activate`)
2. `pip install -r requirements.txt`
3. Copy `.env.example` to `.env` and fill in `DATABASE_URL` and `ADMIN_TOKEN`
4. Run `python app.py`

## GitHub + Render Deploy
- Push to `main` to run `.github/workflows/ci.yml`.
- Once CI passes, Render deploys automatically via `render.yaml`.
- Copy `ADMIN_TOKEN` from **Render Dashboard → localpulse-py → Environment** to open the **Business Portal**.
