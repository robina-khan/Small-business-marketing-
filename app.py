import csv
import hmac
import io
import os
import secrets
import threading
from datetime import date
from urllib.parse import urlparse

import psycopg
from dotenv import load_dotenv
from flask import Flask, Response, g, jsonify, render_template_string, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from psycopg.rows import dict_row
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024  # 100 KB request limit

# Trust Render's reverse proxy headers for accurate client IP & HTTPS detection.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

# In-memory storage is per-worker and meant for piloting; set RATELIMIT_STORAGE_URI
# to a Redis URL when running multi-worker production traffic.
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=os.getenv("RATELIMIT_STORAGE_URI", "memory://"),
)

ALLOWED_CATEGORIES = {"Food & Cafe", "Retail", "Services", "Wellness", "Events"}

_db_init_lock = threading.Lock()
_db_ready = False


def get_database_url() -> str:
    raw = os.getenv("DATABASE_URL", "").strip()
    if not raw:
        raise RuntimeError("DATABASE_URL environment variable is not set.")
    if raw.startswith("postgres://"):
        raw = "postgresql://" + raw[len("postgres://") :]
    return raw


def get_conn():
    dsn = get_database_url()
    kwargs = {"row_factory": dict_row}
    # External Render Postgres URLs require SSL; same-region internal URLs do not.
    needs_ssl = os.getenv("DATABASE_SSL", "").lower() == "true" or ".render.com" in dsn
    if needs_ssl and "sslmode=" not in dsn:
        kwargs["sslmode"] = "require"
    return psycopg.connect(dsn, **kwargs)


def init_db() -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            # Prevents race conditions when multiple Gunicorn workers boot together.
            cur.execute("SELECT pg_advisory_xact_lock(742026);")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS deals (
                  id SERIAL PRIMARY KEY,
                  business_name VARCHAR(120) NOT NULL,
                  category VARCHAR(40) NOT NULL,
                  neighborhood VARCHAR(80) NOT NULL,
                  title VARCHAR(140) NOT NULL,
                  description TEXT NOT NULL,
                  coupon_code VARCHAR(40) NOT NULL,
                  expires_on DATE NOT NULL,
                  contact_url VARCHAR(255) DEFAULT '',
                  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );

                CREATE TABLE IF NOT EXISTS leads (
                  id SERIAL PRIMARY KEY,
                  deal_id INTEGER NOT NULL REFERENCES deals(id) ON DELETE CASCADE,
                  customer_name VARCHAR(100) NOT NULL,
                  contact_info VARCHAR(160) NOT NULL,
                  consent_marketing BOOLEAN NOT NULL DEFAULT TRUE,
                  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );

                CREATE INDEX IF NOT EXISTS idx_deals_neighborhood ON deals(neighborhood);
                CREATE INDEX IF NOT EXISTS idx_deals_expires ON deals(expires_on);
                CREATE INDEX IF NOT EXISTS idx_leads_deal_id ON leads(deal_id);
                """
            )


def ensure_db() -> None:
    global _db_ready
    if _db_ready:
        return
    with _db_init_lock:
        if not _db_ready:
            init_db()
            _db_ready = True


def require_admin():
    configured = os.getenv("ADMIN_TOKEN", "")
    if not configured:
        return jsonify({"error": "ADMIN_TOKEN is not configured on the server."}), 503
    provided = request.headers.get("X-Admin-Token", "")
    if not hmac.compare_digest(provided.encode("utf-8"), configured.encode("utf-8")):
        return jsonify({"error": "Invalid admin token."}), 401
    return None


def is_valid_http_url(value: str) -> bool:
    if not value:
        return True
    try:
        parsed = urlparse(value)
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
    except ValueError:
        return False


def csv_safe(value) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def serialize_deal(row: dict) -> dict:
    item = dict(row)
    if item.get("expires_on") is not None:
        item["expires_on"] = item["expires_on"].isoformat()
    if item.get("created_at") is not None:
        item["created_at"] = item["created_at"].isoformat()
    return item


@app.before_request
def attach_csp_nonce():
    g.csp_nonce = secrets.token_urlsafe(16)


@app.after_request
def add_security_headers(response: Response) -> Response:
    nonce = getattr(g, "csp_nonce", "")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        f"default-src 'self'; "
        f"style-src 'self' 'unsafe-inline'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        f"img-src 'self' data:; "
        f"connect-src 'self'; "
        f"frame-ancestors 'none'; "
        f"base-uri 'self'"
    )
    return response


@app.errorhandler(429)
def handle_rate_limit(_exc):
    return jsonify({"error": "Too many requests. Please try again in 15 minutes."}), 429


@app.errorhandler(413)
def handle_too_large(_exc):
    return jsonify({"error": "Request payload is too large."}), 413


@app.errorhandler(500)
def handle_server_error(exc):
    app.logger.exception("Unhandled server error: %s", exc)
    is_prod = os.getenv("APP_ENV", "production").lower() == "production"
    message = "Internal server error." if is_prod else str(exc)
    return jsonify({"error": message}), 500


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>LocalPulse — Neighborhood Deals &amp; Community Offers</title>
  <style>
    :root {
      --bg: #f6f7f9;
      --card: #ffffff;
      --ink: #17202a;
      --muted: #566573;
      --accent: #0f766e;
      --accent-dark: #115e59;
      --border: #dfe4ea;
      --danger: #b91c1c;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }
    .container { max-width: 1080px; margin: 0 auto; padding: 0 20px; }
    .hero {
      background: linear-gradient(135deg, #0f766e, #155e75);
      color: #fff;
      padding: 40px 0;
      margin-bottom: 24px;
    }
    .hero-inner {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 20px;
      flex-wrap: wrap;
    }
    .eyebrow {
      text-transform: uppercase;
      font-size: 0.75rem;
      letter-spacing: 0.08em;
      opacity: 0.85;
      font-weight: 700;
    }
    .hero h1 { margin: 6px 0 8px; font-size: clamp(1.6rem, 3vw, 2.3rem); }
    .hero p { margin: 0; max-width: 560px; opacity: 0.92; }
    .toolbar {
      display: grid;
      grid-template-columns: 2fr 1fr 1fr;
      gap: 12px;
      margin-bottom: 24px;
    }
    .panel {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 24px;
    }
    .panel-header, .modal-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 16px;
    }
    .panel-header h2, .modal-header h3 { margin: 0; }
    .form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
    .full { grid-column: 1 / -1; }
    .form-actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
    label {
      display: flex;
      flex-direction: column;
      font-size: 0.88rem;
      font-weight: 600;
      gap: 5px;
    }
    .checkbox-row {
      flex-direction: row;
      align-items: flex-start;
      font-weight: 400;
      gap: 8px;
      margin: 6px 0;
    }
    input, select, textarea {
      font: inherit;
      padding: 10px 12px;
      border: 1px solid var(--border);
      border-radius: 8px;
      background: #fff;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
      gap: 18px;
      padding-bottom: 48px;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .card-meta {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 0.78rem;
      gap: 8px;
    }
    .badge {
      background: #ccfbf1;
      color: #115e59;
      padding: 3px 8px;
      border-radius: 999px;
      font-weight: 700;
    }
    .card h3 { margin: 0; font-size: 1.12rem; }
    .card p { margin: 0; color: var(--muted); font-size: 0.92rem; }
    .card-footer {
      margin-top: auto;
      padding-top: 10px;
      border-top: 1px solid var(--border);
      font-size: 0.82rem;
      color: var(--muted);
    }
    .card-actions { display: flex; gap: 8px; flex-wrap: wrap; }
    .btn {
      border: none;
      border-radius: 8px;
      padding: 10px 14px;
      font-weight: 600;
      cursor: pointer;
      font-size: 0.9rem;
      text-decoration: none;
      display: inline-block;
    }
    .btn-primary { background: var(--accent); color: #fff; }
    .btn-primary:hover { background: var(--accent-dark); }
    .btn-secondary { background: #e2e8f0; color: var(--ink); }
    .btn-outline {
      background: transparent;
      color: #fff;
      border: 1.5px solid rgba(255, 255, 255, 0.75);
    }
    .btn-danger { background: #fee2e2; color: var(--danger); }
    .full-width { width: 100%; }
    .icon-btn { background: none; border: none; font-size: 1.2rem; cursor: pointer; }
    .modal {
      border: none;
      border-radius: 12px;
      padding: 22px;
      width: min(440px, 92vw);
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.2);
    }
    .modal::backdrop { background: rgba(15, 23, 42, 0.55); }
    .modal form { display: flex; flex-direction: column; gap: 12px; }
    .coupon-box {
      background: #f0fdfa;
      border: 2px dashed var(--accent);
      border-radius: 8px;
      padding: 12px;
      text-align: center;
      font-size: 1.25rem;
      font-weight: 800;
      letter-spacing: 0.08em;
      color: var(--accent-dark);
    }
    .status { font-size: 0.88rem; color: var(--accent-dark); }
    .status.error { color: var(--danger); }
    .muted { color: var(--muted); margin: 0; font-size: 0.9rem; }
    .hidden { display: none; }
    @media (max-width: 720px) {
      .toolbar, .form-grid { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <header class="hero">
    <div class="container hero-inner">
      <div>
        <span class="eyebrow">Community Marketplace</span>
        <h1>Support local shops. Save around town.</h1>
        <p>Discover deals, flash promos, and neighborhood events posted by independent small businesses near you.</p>
      </div>
      <button id="toggleAdminBtn" class="btn btn-outline" type="button">Business Portal</button>
    </div>
  </header>

  <main class="container">
    <section id="adminPanel" class="panel hidden" aria-label="Business Admin Portal">
      <div class="panel-header">
        <h2>Post a Community Offer</h2>
        <button id="exportLeadsBtn" class="btn btn-secondary" type="button">Export Leads (CSV)</button>
      </div>

      <form id="dealForm" class="form-grid">
        <label class="full">
          Admin Token
          <input id="adminToken" type="password" placeholder="Enter your ADMIN_TOKEN" required />
        </label>
        <label>
          Business Name
          <input name="business_name" required maxlength="120" placeholder="Sunny Side Bakery" />
        </label>
        <label>
          Category
          <select name="category" required>
            <option>Food &amp; Cafe</option>
            <option>Retail</option>
            <option>Services</option>
            <option>Wellness</option>
            <option>Events</option>
          </select>
        </label>
        <label>
          Neighborhood
          <input name="neighborhood" required maxlength="80" placeholder="Downtown" />
        </label>
        <label>
          Expires On
          <input name="expires_on" type="date" required />
        </label>
        <label class="full">
          Offer Headline
          <input name="title" required maxlength="140" placeholder="20% off morning pastries &amp; coffee" />
        </label>
        <label class="full">
          Details
          <textarea name="description" rows="2" required placeholder="Valid Tuesday–Friday before 11 AM. Mention code at checkout."></textarea>
        </label>
        <label>
          Coupon Code
          <input name="coupon_code" required maxlength="40" placeholder="LOCAL20" />
        </label>
        <label>
          Website / WhatsApp Link (optional)
          <input name="contact_url" type="url" placeholder="https://wa.me/15550123456" />
        </label>
        <div class="full form-actions">
          <button type="submit" class="btn btn-primary">Publish Offer</button>
          <span id="adminStatus" class="status"></span>
        </div>
      </form>
    </section>

    <section class="toolbar" aria-label="Filter deals">
      <input id="searchInput" type="search" placeholder="Search shops, dishes, or services..." />
      <select id="categoryFilter">
        <option value="All">All Categories</option>
        <option value="Food & Cafe">Food &amp; Cafe</option>
        <option value="Retail">Retail</option>
        <option value="Services">Services</option>
        <option value="Wellness">Wellness</option>
        <option value="Events">Events</option>
      </select>
      <select id="neighborhoodFilter">
        <option value="All">All Neighborhoods</option>
      </select>
    </section>

    <section id="dealsGrid" class="grid" aria-live="polite"></section>
  </main>

  <dialog id="claimDialog" class="modal">
    <form id="claimForm" method="dialog">
      <div class="modal-header">
        <h3 id="claimTitle">Claim Offer</h3>
        <button type="button" id="closeDialogBtn" class="icon-btn" aria-label="Close">✕</button>
      </div>
      <p id="claimBusiness" class="muted"></p>
      <label>
        Your Name
        <input id="customerName" required maxlength="100" placeholder="Alex Rivera" />
      </label>
      <label>
        Email or WhatsApp / Phone
        <input id="contactInfo" required maxlength="160" placeholder="alex@example.com" />
      </label>
      <label class="checkbox-row">
        <input id="consentMarketing" type="checkbox" checked required />
        <span>Share my contact with this business to unlock the code and receive local promos.</span>
      </label>
      <div id="couponResult" class="coupon-box hidden"></div>
      <div id="claimError" class="status error"></div>
      <button id="submitClaimBtn" type="submit" class="btn btn-primary full-width">Unlock Coupon Code</button>
    </form>
  </dialog>

  <script nonce="{{ csp_nonce }}">
    let activeDeals = [];
    let selectedDealId = null;

    const dealsGrid = document.getElementById('dealsGrid');
    const searchInput = document.getElementById('searchInput');
    const categoryFilter = document.getElementById('categoryFilter');
    const neighborhoodFilter = document.getElementById('neighborhoodFilter');
    const adminPanel = document.getElementById('adminPanel');
    const toggleAdminBtn = document.getElementById('toggleAdminBtn');
    const dealForm = document.getElementById('dealForm');
    const adminStatus = document.getElementById('adminStatus');
    const exportLeadsBtn = document.getElementById('exportLeadsBtn');

    const claimDialog = document.getElementById('claimDialog');
    const claimForm = document.getElementById('claimForm');
    const claimTitle = document.getElementById('claimTitle');
    const claimBusiness = document.getElementById('claimBusiness');
    const couponResult = document.getElementById('couponResult');
    const claimError = document.getElementById('claimError');
    const submitClaimBtn = document.getElementById('submitClaimBtn');

    function escapeHtml(text) {
      return String(text ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    }

    function safeUrl(url) {
      if (!url) return '';
      try {
        const parsed = new URL(url);
        return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : '';
      } catch {
        return '';
      }
    }

    async function fetchDeals() {
      const params = new URLSearchParams();
      if (categoryFilter.value !== 'All') params.set('category', categoryFilter.value);
      if (neighborhoodFilter.value !== 'All') params.set('neighborhood', neighborhoodFilter.value);
      if (searchInput.value.trim()) params.set('search', searchInput.value.trim());

      const res = await fetch(`/api/deals?${params.toString()}`);
      if (!res.ok) {
        dealsGrid.innerHTML = `<div class="panel full"><p class="status error">Could not load offers right now. Please refresh in a moment.</p></div>`;
        return;
      }
      const data = await res.json();
      activeDeals = data.deals || [];
      updateNeighborhoodDropdown(activeDeals);
      renderDeals(activeDeals);
    }

    function updateNeighborhoodDropdown(deals) {
      const current = neighborhoodFilter.value;
      const known = new Set(Array.from(neighborhoodFilter.options).map((o) => o.value));
      deals.forEach((d) => {
        if (!known.has(d.neighborhood)) {
          const opt = document.createElement('option');
          opt.value = d.neighborhood;
          opt.textContent = d.neighborhood;
          neighborhoodFilter.appendChild(opt);
          known.add(d.neighborhood);
        }
      });
      neighborhoodFilter.value = current;
    }

    function renderDeals(deals) {
      const showDelete = !adminPanel.classList.contains('hidden');
      if (!deals.length) {
        dealsGrid.innerHTML = `<div class="panel full"><p class="muted">No active offers found yet. Open the <strong>Business Portal</strong> to publish the first local deal.</p></div>`;
        return;
      }

      dealsGrid.innerHTML = deals
        .map((deal) => {
          const expiry = String(deal.expires_on).slice(0, 10);
          const link = safeUrl(deal.contact_url);
          return `
            <article class="card">
              <div class="card-meta">
                <span class="badge">${escapeHtml(deal.category)}</span>
                <span>${escapeHtml(deal.neighborhood)}</span>
              </div>
              <h3>${escapeHtml(deal.title)}</h3>
              <p><strong>${escapeHtml(deal.business_name)}</strong></p>
              <p>${escapeHtml(deal.description)}</p>
              <div class="card-footer">
                <span>Ends ${escapeHtml(expiry)} &middot; ${deal.claim_count} claimed</span>
              </div>
              <div class="card-actions">
                <button class="btn btn-primary" data-claim-id="${deal.id}" type="button">Claim Deal</button>
                ${link ? `<a class="btn btn-secondary" href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">Visit</a>` : ''}
                ${showDelete ? `<button class="btn btn-danger" data-delete-id="${deal.id}" type="button">Delete</button>` : ''}
              </div>
            </article>
          `;
        })
        .join('');
    }

    dealsGrid.addEventListener('click', async (event) => {
      const claimBtn = event.target.closest('[data-claim-id]');
      if (claimBtn) {
        const deal = activeDeals.find((d) => d.id === Number(claimBtn.dataset.claimId));
        if (!deal) return;
        selectedDealId = deal.id;
        claimTitle.textContent = deal.title;
        claimBusiness.textContent = `${deal.business_name} (${deal.neighborhood})`;
        couponResult.classList.add('hidden');
        claimError.textContent = '';
        submitClaimBtn.classList.remove('hidden');
        claimForm.reset();
        document.getElementById('consentMarketing').checked = true;
        claimDialog.showModal();
        return;
      }

      const deleteBtn = event.target.closest('[data-delete-id]');
      if (deleteBtn) {
        const token = document.getElementById('adminToken').value.trim();
        if (!token) {
          alert('Enter your Admin Token in the Business Portal first.');
          return;
        }
        const res = await fetch(`/api/deals/${deleteBtn.dataset.deleteId}`, {
          method: 'DELETE',
          headers: { 'X-Admin-Token': token },
        });
        if (!res.ok) {
          const err = await res.json();
          alert(err.error || 'Could not delete offer.');
          return;
        }
        await fetchDeals();
      }
    });

    document.getElementById('closeDialogBtn').addEventListener('click', () => claimDialog.close());

    claimForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      claimError.textContent = '';
      const res = await fetch(`/api/deals/${selectedDealId}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          customer_name: document.getElementById('customerName').value.trim(),
          contact_info: document.getElementById('contactInfo').value.trim(),
          consent_marketing: document.getElementById('consentMarketing').checked,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        claimError.textContent = data.error || 'Unable to claim offer.';
        return;
      }
      couponResult.textContent = `Code: ${data.deal.coupon_code}`;
      couponResult.classList.remove('hidden');
      submitClaimBtn.classList.add('hidden');
      await fetchDeals();
    });

    toggleAdminBtn.addEventListener('click', () => {
      adminPanel.classList.toggle('hidden');
      renderDeals(activeDeals);
    });

    dealForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      adminStatus.textContent = 'Publishing...';
      adminStatus.classList.remove('error');

      const formData = new FormData(dealForm);
      const token = document.getElementById('adminToken').value.trim();
      const payload = Object.fromEntries(formData.entries());

      const res = await fetch('/api/deals', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Admin-Token': token,
        },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        adminStatus.textContent = data.error || 'Failed to publish.';
        adminStatus.classList.add('error');
        return;
      }
      adminStatus.textContent = 'Offer published!';
      dealForm.reset();
      document.getElementById('adminToken').value = token;
      await fetchDeals();
    });

    exportLeadsBtn.addEventListener('click', async () => {
      const token = document.getElementById('adminToken').value.trim();
      if (!token) {
        adminStatus.textContent = 'Enter your Admin Token to export leads.';
        adminStatus.classList.add('error');
        return;
      }
      const res = await fetch('/api/leads/export', { headers: { 'X-Admin-Token': token } });
      if (!res.ok) {
        adminStatus.textContent = 'Invalid token or export failed.';
        adminStatus.classList.add('error');
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'community-leads.csv';
      link.click();
      URL.revokeObjectURL(url);
    });

    let searchTimer;
    searchInput.addEventListener('input', () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(fetchDeals, 250);
    });
    categoryFilter.addEventListener('change', fetchDeals);
    neighborhoodFilter.addEventListener('change', fetchDeals);

    fetchDeals();
  </script>
</body>
</html>
"""


@app.get("/")
def index():
    return render_template_string(HTML_PAGE, csp_nonce=g.csp_nonce)


@app.get("/healthz")
@limiter.exempt
def healthz():
    ensure_db()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1;")
    return jsonify({"status": "ok"}), 200


@app.get("/api/deals")
def list_deals():
    ensure_db()
    category = (request.args.get("category") or "").strip()
    neighborhood = (request.args.get("neighborhood") or "").strip()
    search = (request.args.get("search") or "").strip()

    conditions = ["d.expires_on >= CURRENT_DATE"]
    params = []

    if category and category != "All":
        conditions.append("d.category = %s")
        params.append(category)
    if neighborhood and neighborhood != "All":
        conditions.append("LOWER(d.neighborhood) = LOWER(%s)")
        params.append(neighborhood)
    if search:
        pattern = f"%{search}%"
        conditions.append(
            "(d.title ILIKE %s OR d.business_name ILIKE %s OR d.description ILIKE %s)"
        )
        params.extend([pattern, pattern, pattern])

    where_sql = " AND ".join(conditions)
    query = f"""
        SELECT
          d.id,
          d.business_name,
          d.category,
          d.neighborhood,
          d.title,
          d.description,
          d.expires_on,
          d.contact_url,
          d.created_at,
          COUNT(l.id)::int AS claim_count
        FROM deals d
        LEFT JOIN leads l ON l.deal_id = d.id
        WHERE {where_sql}
        GROUP BY d.id
        ORDER BY d.created_at DESC
        LIMIT 100
    """

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(query, params)
            rows = [serialize_deal(r) for r in cur.fetchall()]

    return jsonify({"deals": rows})


@app.post("/api/deals/<int:deal_id>/claim")
@limiter.limit("30 per 15 minutes")
def claim_deal(deal_id: int):
    ensure_db()
    payload = request.get_json(silent=True) or {}
    customer_name = str(payload.get("customer_name") or "").strip()
    contact_info = str(payload.get("contact_info") or "").strip()
    consent = bool(payload.get("consent_marketing"))

    if len(customer_name) < 2 or len(customer_name) > 100:
        return jsonify({"error": "Please enter your name (2-100 characters)."}), 400
    if len(contact_info) < 5 or len(contact_info) > 160:
        return jsonify({"error": "Please enter a valid email or phone number."}), 400
    if not consent:
        return jsonify({"error": "Please confirm permission to receive your coupon and updates."}), 400

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, business_name, title, coupon_code, expires_on
                FROM deals
                WHERE id = %s AND expires_on >= CURRENT_DATE
                """,
                (deal_id,),
            )
            deal = cur.fetchone()
            if not deal:
                return jsonify({"error": "This offer has expired or does not exist."}), 404

            cur.execute(
                """
                INSERT INTO leads (deal_id, customer_name, contact_info, consent_marketing)
                VALUES (%s, %s, %s, %s)
                """,
                (deal_id, customer_name, contact_info, consent),
            )

    return jsonify({"deal": serialize_deal(deal)}), 201


@app.post("/api/deals")
def create_deal():
    auth_error = require_admin()
    if auth_error:
        return auth_error

    ensure_db()
    payload = request.get_json(silent=True) or {}
    business_name = str(payload.get("business_name") or "").strip()
    category = str(payload.get("category") or "").strip()
    neighborhood = str(payload.get("neighborhood") or "").strip()
    title = str(payload.get("title") or "").strip()
    description = str(payload.get("description") or "").strip()
    coupon_code = str(payload.get("coupon_code") or "").strip().upper()
    expires_on = str(payload.get("expires_on") or "").strip()
    contact_url = str(payload.get("contact_url") or "").strip()

    if not all([business_name, neighborhood, title, description, coupon_code, expires_on]):
        return jsonify({"error": "All required fields must be filled out."}), 400
    if category not in ALLOWED_CATEGORIES:
        return jsonify({"error": "Invalid category selected."}), 400
    try:
        parsed_date = date.fromisoformat(expires_on)
    except ValueError:
        return jsonify({"error": "Expiry date must use YYYY-MM-DD format."}), 400
    if not is_valid_http_url(contact_url):
        return jsonify({"error": "Website / WhatsApp link must start with https:// or http://."}), 400

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO deals
                  (business_name, category, neighborhood, title, description, coupon_code, expires_on, contact_url)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id, business_name, category, neighborhood, title, description, coupon_code, expires_on, contact_url, created_at
                """,
                (
                    business_name,
                    category,
                    neighborhood,
                    title,
                    description,
                    coupon_code,
                    parsed_date,
                    contact_url,
                ),
            )
            created = cur.fetchone()

    return jsonify({"deal": serialize_deal(created)}), 201


@app.delete("/api/deals/<int:deal_id>")
def delete_deal(deal_id: int):
    auth_error = require_admin()
    if auth_error:
        return auth_error

    ensure_db()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM deals WHERE id = %s", (deal_id,))
            if cur.rowcount == 0:
                return jsonify({"error": "Deal not found."}), 404

    return jsonify({"deleted": True})


@app.get("/api/leads/export")
def export_leads():
    auth_error = require_admin()
    if auth_error:
        return auth_error

    ensure_db()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                  l.created_at,
                  d.business_name,
                  d.title AS deal_title,
                  d.coupon_code,
                  l.customer_name,
                  l.contact_info
                FROM leads l
                JOIN deals d ON d.id = l.deal_id
                WHERE l.consent_marketing = TRUE
                ORDER BY l.created_at DESC
                """
            )
            rows = cur.fetchall()

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Claimed At", "Business", "Offer", "Coupon Code", "Customer Name", "Contact"])
    for r in rows:
        writer.writerow(
            [
                csv_safe(r["created_at"].isoformat()),
                csv_safe(r["business_name"]),
                csv_safe(r["deal_title"]),
                csv_safe(r["coupon_code"]),
                csv_safe(r["customer_name"]),
                csv_safe(r["contact_info"]),
            ]
        )

    return Response(
        buffer.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=community-leads.csv"},
    )


if __name__ == "__main__":
    init_db()
    port = int(os.getenv("PORT", "5000"))
    debug_mode = os.getenv("APP_ENV", "development").lower() != "production"
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
