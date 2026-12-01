import os, sqlite3, secrets, hashlib, hmac, datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, g
from werkzeug.security import generate_password_hash, check_password_hash

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("FW_ERP_DB", os.path.join(APP_DIR, "fly_wings_erp.db"))
SECRET_KEY = os.environ.get("FW_ERP_SECRET", "")
if not SECRET_KEY:
    # For a persistent deployment, set FW_ERP_SECRET in the server environment.
    SECRET_KEY = secrets.token_hex(32)

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FW_ERP_HTTPS", "0") == "1",
    PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=8),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

DEPARTMENTS = {
    "Administration": "admin",
    "Human Resources": "hr",
    "Finance": "finance",
    "Flight Operations": "operations",
    "Training": "training",
    "Maintenance": "maintenance",
    "Procurement": "procurement",
    "Sales & Enquiries": "sales",
    "IT Support": "it",
}
MODULES = {
    "hr": ("Human Resources", "Employee records and HR requests"),
    "finance": ("Finance & Accounts", "Expense, invoice and payment tracking"),
    "operations": ("Flight Operations", "Operational coordination and flight activity"),
    "training": ("Training & Scheduling", "Training sessions, batches and progress"),
    "maintenance": ("Maintenance", "Equipment defects and maintenance actions"),
    "procurement": ("Procurement & Inventory", "Purchase requests and supplier follow-up"),
    "sales": ("Sales & Enquiries", "Customer enquiries and admission follow-up"),
    "it": ("IT Service Desk", "IT support, access and asset requests"),
    "admin": ("Administration", "Company-wide requests and user administration"),
}

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=30)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA busy_timeout = 30000")
    return g.db

@app.teardown_appcontext
def close_db(error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

DEFAULT_USERS = (
    ("admin", "Administrator", "Administration", "admin", "FWadmin@123"),
    ("hr01", "HR", "Human Resources", "employee", "FWhr@123"),
    ("fin01", "Finance", "Finance", "employee", "FWfin@123"),
    ("ops01", "Operations", "Flight Operations", "employee", "FWops@123"),
    ("trn01", "Training", "Training", "employee", "FWtrn@123"),
    ("mnt01", "Maintenance", "Maintenance", "employee", "FWmnt@123"),
    ("prc01", "Procurement", "Procurement", "employee", "FWprc@123"),
    ("sal01", "Sales", "Sales & Enquiries", "employee", "FWsal@123"),
    ("it01", "IT", "IT Support", "employee", "FWir@123"),
)

def init_db():
    seeded = []
    for username, full_name, department, role, password in DEFAULT_USERS:
        seeded.append((username, full_name, "", department, role, generate_password_hash(password),
                        datetime.datetime.now().strftime("%Y-%m-%d %H:%M")))
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL COLLATE NOCASE,
        full_name TEXT NOT NULL,
        email TEXT,
        department TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'employee',
        password_hash TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS work_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        details TEXT,
        department TEXT NOT NULL,
        category TEXT NOT NULL,
        priority TEXT NOT NULL DEFAULT 'Normal',
        status TEXT NOT NULL DEFAULT 'Open',
        due_date TEXT,
        created_by INTEGER NOT NULL REFERENCES users(id),
        assigned_to TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        actor_id INTEGER,
        action TEXT NOT NULL,
        entity TEXT NOT NULL,
        entity_id INTEGER,
        created_at TEXT NOT NULL
    )""")
    conn.commit()
    conn.executemany("""INSERT OR IGNORE INTO users(username,full_name,email,department,role,password_hash,created_at)
        VALUES(?,?,?,?,?,?,?)""", seeded)
    conn.commit()
    conn.close()

def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M")

def log_action(action, entity, entity_id=None):
    db().execute("INSERT INTO audit_log(actor_id,action,entity,entity_id,created_at) VALUES(?,?,?,?,?)",
                 (session.get("user_id"), action, entity, entity_id, now()))
    db().commit()

def current_user():
    if "user" not in g:
        uid = session.get("user_id")
        g.user = db().execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone() if uid else None
    return g.user

@app.before_request
def csrf_setup():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)

@app.context_processor
def inject_globals():
    return {"current_user": current_user(), "csrf_token": session.get("csrf", ""),
            "departments": list(DEPARTMENTS.keys()), "modules": MODULES}

def csrf_protect(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if request.method == "POST":
            token = request.form.get("csrf_token", "")
            if not token or not hmac.compare_digest(token, session.get("csrf", "")):
                abort(400, "Security token expired. Refresh and try again.")
        return fn(*args, **kwargs)
    return wrapped

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user()["role"] != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapped

def visible_items():
    u = current_user()
    if u["role"] == "admin":
        return db().execute("""SELECT w.*,u.full_name AS creator FROM work_items w
            JOIN users u ON u.id=w.created_by ORDER BY w.id DESC""").fetchall()
    return db().execute("""SELECT w.*,u.full_name AS creator FROM work_items w
        JOIN users u ON u.id=w.created_by WHERE w.department=? ORDER BY w.id DESC""",
        (u["department"],)).fetchall()

@app.route("/setup", methods=["GET", "POST"])
def setup():
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db().execute("SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1",
                            (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["csrf"] = secrets.token_urlsafe(32)
            session.permanent = True
            log_action("login", "session")
            return redirect(url_for("dashboard"))
        flash("Invalid user ID or password, or the account is inactive.", "error")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
@csrf_protect
def logout():
    log_action("logout", "session")
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@login_required
def dashboard():
    u = current_user()
    items = visible_items()
    stats = {
        "total": len(items),
        "open": sum(x["status"] == "Open" for x in items),
        "progress": sum(x["status"] == "In Progress" for x in items),
        "completed": sum(x["status"] == "Completed" for x in items),
    }
    users_count = db().execute("SELECT COUNT(*) FROM users WHERE active=1").fetchone()[0] if u["role"] == "admin" else None
    return render_template("dashboard.html", stats=stats, items=items[:8], users_count=users_count)

@app.route("/work-items")
@login_required
def work_items():
    return render_template("work_items.html", items=visible_items())

@app.route("/work-items/new", methods=["GET", "POST"])
@login_required
@csrf_protect
def new_work_item():
    u = current_user()
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        details = request.form.get("details", "").strip()
        category = request.form.get("category", "General").strip()
        priority = request.form.get("priority", "Normal")
        due_date = request.form.get("due_date", "")
        dept = request.form.get("department", u["department"])
        if u["role"] != "admin":
            dept = u["department"]
        if not title:
            flash("A title is required.", "error")
        else:
            cur = db().execute("""INSERT INTO work_items(title,details,department,category,priority,status,due_date,created_by,assigned_to,created_at,updated_at)
                VALUES(?,?,?,?,?,'Open',?,?,?,?,?)""",
                (title, details, dept, category, priority, due_date, u["id"],
                 request.form.get("assigned_to", "").strip(), now(), now()))
            db().commit()
            log_action("create", "work_item", cur.lastrowid)
            flash("Work item created.", "success")
            return redirect(url_for("work_items"))
    return render_template("new_work_item.html")

@app.route("/work-items/<int:item_id>/status", methods=["POST"])
@login_required
@csrf_protect
def update_status(item_id):
    u = current_user()
    item = db().execute("SELECT * FROM work_items WHERE id=?", (item_id,)).fetchone()
    if not item:
        abort(404)
    if u["role"] != "admin" and item["department"] != u["department"]:
        abort(403)
    status = request.form.get("status")
    if status not in ("Open", "In Progress", "Completed", "On Hold"):
        abort(400)
    db().execute("UPDATE work_items SET status=?,updated_at=? WHERE id=?", (status, now(), item_id))
    db().commit()
    log_action("update_status", "work_item", item_id)
    flash("Status updated.", "success")
    return redirect(request.referrer or url_for("work_items"))

@app.route("/admin/users")
@admin_required
def users():
    all_users = db().execute("SELECT id,username,full_name,email,department,role,active,created_at FROM users ORDER BY id DESC").fetchall()
    return render_template("users.html", users=all_users)

@app.route("/admin/users/new", methods=["GET", "POST"])
@admin_required
@csrf_protect
def new_user():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip()
        dept = request.form.get("department", "")
        role = "admin" if request.form.get("role") == "admin" else "employee"
        password = request.form.get("password", "")
        if len(username) < 4 or len(full_name) < 2 or dept not in DEPARTMENTS or len(password) < 12:
            flash("Check all fields. User ID must be 4+ characters and password at least 12 characters.", "error")
        else:
            try:
                db().execute("""INSERT INTO users(username,full_name,email,department,role,password_hash,created_at)
                    VALUES(?,?,?,?,?,?,?)""",
                    (username, full_name, email, dept, role, generate_password_hash(password), now()))
                db().commit()
                log_action("create", "user")
                flash("Employee login created.", "success")
                return redirect(url_for("users"))
            except sqlite3.IntegrityError:
                flash("That user ID already exists.", "error")
    return render_template("new_user.html")

@app.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@admin_required
@csrf_protect
def toggle_user(user_id):
    if user_id == current_user()["id"]:
        flash("You cannot deactivate your own active session.", "error")
    else:
        db().execute("UPDATE users SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?", (user_id,))
        db().commit()
        log_action("toggle_account", "user", user_id)
        flash("Account status changed.", "success")
    return redirect(url_for("users"))

@app.route("/module/<module_key>")
@login_required
def module_page(module_key):
    if module_key not in MODULES:
        abort(404)
    u = current_user()
    if u["role"] != "admin" and u["department"] != DEPARTMENTS.get(MODULES[module_key][0], MODULES[module_key][0]):
        # department module access is role-scoped; admin sees all.
        allowed = {
            "hr": "Human Resources", "finance": "Finance", "operations": "Flight Operations",
            "training": "Training", "maintenance": "Maintenance", "procurement": "Procurement",
            "sales": "Sales & Enquiries", "it": "IT Support", "admin": "Administration"
        }
        if u["department"] != allowed[module_key]:
            abort(403)
    items = db().execute("""SELECT w.*,u.full_name AS creator FROM work_items w
        JOIN users u ON u.id=w.created_by WHERE w.department=? ORDER BY w.id DESC""",
        (MODULES[module_key][0],)).fetchall()
    return render_template("module.html", module_key=module_key, module=MODULES[module_key], items=items)

@app.route("/admin/audit")
@admin_required
def audit():
    rows = db().execute("""SELECT a.*,u.username FROM audit_log a LEFT JOIN users u ON u.id=a.actor_id
        ORDER BY a.id DESC LIMIT 100""").fetchall()
    return render_template("audit.html", rows=rows)

@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="You do not have permission to view this area."), 403

@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="The requested page was not found."), 404

init_db()
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
