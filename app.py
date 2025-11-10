# app.py (updated: adds user_profiles, profile flow, admin applicants view)
from flask import (
    Flask, render_template, request, redirect, url_for, flash,
    session, send_from_directory, abort
)
import sqlite3, os, uuid
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from datetime import datetime

# ---------- Configuration ----------
app = Flask(__name__)
app.secret_key = "replace_this_with_a_strong_secret"  # change in production
DB = "jobportal.db"
UPLOAD_FOLDER = "uploads"
ALLOWED = {"pdf", "doc", "docx", "txt"}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

# ---------- DB helpers ----------
def get_conn():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def row_to_dict(row):
    if row is None:
        return None
    return {k: row[k] for k in row.keys()}

def rows_to_dicts(rows):
    return [row_to_dict(r) for r in rows]

def table_has_column(conn, table, column):
    cur = conn.execute(f"PRAGMA table_info({table})").fetchall()
    for c in cur:
        if c["name"] == column:
            return True
    return False

def init_db():
    conn = get_conn()
    cur = conn.cursor()

    # users
    cur.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT DEFAULT 'user'
    )''')

    # user_profiles: new table for profile details + resume
    cur.execute('''CREATE TABLE IF NOT EXISTS user_profiles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER UNIQUE,
        qualification TEXT,
        experience_years INTEGER,
        skills TEXT,
        resume TEXT,
        updated_on TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )''')

    # jobs
    cur.execute('''CREATE TABLE IF NOT EXISTS jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        company TEXT NOT NULL,
        location TEXT,
        salary INTEGER,
        job_type TEXT,
        experience_level TEXT,
        description TEXT,
        posted_date TEXT,
        expiry_date TEXT,
        posted_by INTEGER
    )''')

    # applications
    cur.execute('''CREATE TABLE IF NOT EXISTS applications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        job_id INTEGER,
        name TEXT,
        email TEXT,
        cover_letter TEXT,
        resume TEXT,
        status TEXT DEFAULT 'Pending',
        applied_on TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(job_id) REFERENCES jobs(id)
    )''')

    # saved jobs
    cur.execute('''CREATE TABLE IF NOT EXISTS saved_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        job_id INTEGER,
        UNIQUE(user_id, job_id),
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(job_id) REFERENCES jobs(id)
    )''')

    conn.commit()

    # create default admin if none exists
    admin = conn.execute("SELECT * FROM users WHERE role='admin'").fetchone()
    if not admin:
        conn.execute("INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
                     ("Admin", "admin@jobportal.com", generate_password_hash("admin123"), "admin"))
        conn.commit()
    conn.close()

# ---------- Utilities ----------
def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED

def require_login(f):
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    wrapper.__name__ = f.__name__
    return wrapper

def require_admin(f):
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Admin access required.", "danger")
            return redirect(url_for("adminlogin"))
        return f(*args, **kwargs)
    wrapper.__name__ = f.__name__
    return wrapper

# ---------- Routes (kept existing functionality) ----------

@app.route("/")
@app.route("/index")
def index():
    conn = get_conn()
    rows = conn.execute(
        "SELECT *, COALESCE(posted_date, '') as posted_date FROM jobs ORDER BY posted_date DESC, id DESC LIMIT 6"
    ).fetchall()
    conn.close()
    jobs = rows_to_dicts(rows)
    for j in jobs:
        j["posted_on"] = j.get("posted_date") or ""
    return render_template("index.html", jobs=jobs)

# Register
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not (name and email and password):
            flash("Please fill all fields.", "warning")
            return render_template("register.html")
        hashed = generate_password_hash(password)
        conn = get_conn()
        try:
            conn.execute("INSERT INTO users (name,email,password) VALUES (?, ?, ?)", (name, email, hashed))
            conn.commit()
            flash("Registration successful. Please login.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Email already registered.", "danger")
        finally:
            conn.close()
    return render_template("register.html")

# Login (user)
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        conn = get_conn()
        user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["role"] = user["role"]
            flash("Login successful.", "success")
            # redirect appropriately
            if user["role"] == "admin":
                return redirect(url_for("admindashboard"))
            return redirect(url_for("userdashboard"))
        flash("Invalid credentials.", "danger")
    return render_template("login.html")

# Admin login (separate)
@app.route("/admin/login", methods=["GET", "POST"])
def adminlogin():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        conn = get_conn()
        admin = conn.execute(
            "SELECT * FROM users WHERE role='admin' AND (email=? OR name=?)", (username.lower(), username)
        ).fetchone()
        conn.close()
        if admin and check_password_hash(admin["password"], password):
            session.clear()
            session["user_id"] = admin["id"]
            session["user_name"] = admin["name"]
            session["role"] = "admin"
            flash("Admin logged in.", "success")
            return redirect(url_for("admindashboard"))
        flash("Invalid admin credentials.", "danger")
    return render_template("admin_login.html")

# Logout
@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("index"))

# Admin dashboard - list jobs
@app.route("/admin/dashboard")
@require_admin
def admindashboard():
    conn = get_conn()
    rows = conn.execute("SELECT *, COALESCE(posted_date,'') as posted_date FROM jobs ORDER BY posted_date DESC, id DESC").fetchall()
    conn.close()
    jobs = rows_to_dicts(rows)
    for j in jobs:
        j["posted_on"] = j.get("posted_date") or ""
    return render_template("admindashboard.html", jobs=jobs)

# Admin: applicants detailed view (new)
@app.route("/admin/applicants")
@require_admin
def admin_applicants():
    conn = get_conn()
    rows = conn.execute("""
        SELECT a.id as application_id, a.applied_on, a.status,
               a.cover_letter, a.resume as application_resume,
               u.id as user_id, u.name as user_name, u.email as user_email,
               p.qualification, p.experience_years, p.skills, p.resume as profile_resume,
               j.id as job_id, j.title as job_title, j.company as job_company
        FROM applications a
        LEFT JOIN users u ON a.user_id = u.id
        LEFT JOIN user_profiles p ON p.user_id = u.id
        LEFT JOIN jobs j ON a.job_id = j.id
        ORDER BY a.applied_on DESC
    """).fetchall()
    conn.close()
    applicants = rows_to_dicts(rows)
    return render_template("admin_applicants.html", applicants=applicants)

# Add job (admin)
@app.route("/addjob", methods=["GET", "POST"])
@require_admin
def addjob():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        company = request.form.get("company", "").strip()
        location = request.form.get("location", "").strip()
        salary = request.form.get("salary", "").strip()
        job_type = request.form.get("job_type", "").strip()
        experience = request.form.get("experience_level", "").strip()
        description = request.form.get("description", "").strip()
        posted_date = datetime.utcnow().date().isoformat()

        conn = get_conn()
        conn.execute(
            """INSERT INTO jobs (title, company, location, salary, job_type, experience_level, description, posted_date, posted_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (title, company, location, salary, job_type, experience, description, posted_date, session["user_id"]),
        )
        conn.commit()
        conn.close()
        flash("Job added successfully.", "success")
        return redirect(url_for("admindashboard"))
    return render_template("addjob.html")

# User dashboard
@app.route("/userdashboard")
@require_login
def userdashboard():
    conn = get_conn()
    user = conn.execute("SELECT id, name, email FROM users WHERE id=?", (session["user_id"],)).fetchone()
    applications = conn.execute(
        """SELECT a.*, j.title, j.company, j.location
           FROM applications a
           LEFT JOIN jobs j ON a.job_id=j.id
           WHERE a.user_id=? ORDER BY a.applied_on DESC""",
        (session["user_id"],)
    ).fetchall()
    # get profile if exists
    profile = conn.execute("SELECT * FROM user_profiles WHERE user_id=?", (session["user_id"],)).fetchone()
    conn.close()
    return render_template("userdashboard.html",
                           user=row_to_dict(user),
                           applications=rows_to_dicts(applications),
                           profile=row_to_dict(profile))

# ---------------- Profile (new) ----------------
@app.route("/profile", methods=["GET", "POST"])
@require_login
def profile():
    conn = get_conn()
    profile = conn.execute("SELECT * FROM user_profiles WHERE user_id=?", (session["user_id"],)).fetchone()

    if request.method == "POST":
        qualification = request.form.get("qualification", "").strip()
        experience_years = request.form.get("experience_years", "").strip()
        skills = request.form.get("skills", "").strip()

        # file upload
        resume_file = request.files.get("resume")
        resume_filename = profile["resume"] if profile and profile["resume"] else None

        if resume_file and resume_file.filename:
            if not allowed_file(resume_file.filename):
                flash("Invalid resume file type. Allowed: pdf, doc, docx, txt", "danger")
                conn.close()
                return render_template("profile.html", profile=row_to_dict(profile))
            original = secure_filename(resume_file.filename)
            unique = f"{uuid.uuid4().hex}_{original}"
            save_path = os.path.join(app.config["UPLOAD_FOLDER"], unique)
            resume_file.save(save_path)
            resume_filename = unique

        now = datetime.utcnow().isoformat()
        if profile:
            # update
            conn.execute("""UPDATE user_profiles SET qualification=?, experience_years=?, skills=?, resume=?, updated_on=?
                            WHERE user_id=?""",
                         (qualification or profile["qualification"],
                          int(experience_years) if experience_years.isdigit() else profile["experience_years"],
                          skills or profile["skills"],
                          resume_filename,
                          now,
                          session["user_id"]))
        else:
            # insert
            conn.execute("""INSERT INTO user_profiles (user_id, qualification, experience_years, skills, resume, updated_on)
                            VALUES (?, ?, ?, ?, ?, ?)""",
                         (session["user_id"],
                          qualification,
                          int(experience_years) if experience_years.isdigit() else None,
                          skills,
                          resume_filename,
                          now))
        conn.commit()
        conn.close()
        flash("Profile saved successfully.", "success")
        return redirect(url_for("userdashboard"))

    conn.close()
    return render_template("profile.html", profile=row_to_dict(profile))

# ---------------- Search jobs (kept) ----------------
@app.route("/searchjobs", methods=["GET", "POST"])
@require_login
def searchjobs():
    q = ""
    filters = {
        "location": request.args.get("location", "").strip(),
        "company": request.args.get("company", "").strip(),
        "salary": request.args.get("salary", "").strip()
    }

    if request.method == "POST":
        q = request.form.get("keyword", "").strip()
    else:
        q = request.args.get("keyword", "").strip()

    query = "SELECT *, COALESCE(posted_date,'') as posted_date FROM jobs WHERE 1=1"
    params = []

    # Keyword search
    if q:
        query += " AND (title LIKE ? OR company LIKE ? OR location LIKE ? OR description LIKE ?)"
        like = f"%{q}%"
        params += [like, like, like, like]

    # Filters
    if filters["location"]:
        query += " AND location LIKE ?"
        params.append(f"%{filters['location']}%")

    if filters["company"]:
        query += " AND company LIKE ?"
        params.append(f"%{filters['company']}%")

    if filters["salary"]:
        # if salary numeric, search numeric; else substring
        if filters["salary"].isdigit():
            query += " AND CAST(salary AS INTEGER) >= ?"
            params.append(int(filters["salary"]))
        else:
            query += " AND salary LIKE ?"
            params.append(f"%{filters['salary']}%")

    query += " ORDER BY posted_date DESC"

    conn = get_conn()
    rows = conn.execute(query, params).fetchall()
    conn.close()

    jobs = rows_to_dicts(rows)
    for j in jobs:
        j["posted_on"] = j.get("posted_date") or ""
    return render_template("searchjobs.html", jobs=jobs, keyword=q, filters=filters)

# ---------------- Apply job (improved flow) ----------------
@app.route("/applyjob/<int:job_id>", methods=["GET", "POST"])
@require_login
def applyjob(job_id):
    conn = get_conn()
    job_row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    if not job_row:
        conn.close()
        flash("Job not found.", "warning")
        return redirect(url_for("searchjobs"))
    job = row_to_dict(job_row)

    # fetch user profile
    profile = conn.execute("SELECT * FROM user_profiles WHERE user_id=?", (session["user_id"],)).fetchone()
    profile_d = row_to_dict(profile)

    if request.method == "POST":
        # final submission from confirmation form
        name = request.form.get("name", "").strip() or session.get("user_name")
        email = request.form.get("email", "").strip()
        cover = request.form.get("cover_letter", "").strip()

        # choose resume: either uploaded now or from profile
        resume_file = request.files.get("resume")
        resume_filename = None
        if resume_file and resume_file.filename:
            if not allowed_file(resume_file.filename):
                flash("Invalid resume type.", "danger")
                conn.close()
                return render_template("applyjob.html", job=job, profile=profile_d)
            original = secure_filename(resume_file.filename)
            unique = f"{uuid.uuid4().hex}_{original}"
            resume_file.save(os.path.join(app.config["UPLOAD_FOLDER"], unique))
            resume_filename = unique
        else:
            # fallback to profile resume if available
            resume_filename = profile_d.get("resume") if profile_d else None

        applied_on = datetime.utcnow().isoformat()
        # avoid duplicate application
        exists = conn.execute("SELECT * FROM applications WHERE user_id=? AND job_id=?", (session["user_id"], job_id)).fetchone()
        if exists:
            conn.close()
            flash("You already applied to this job.", "info")
            return redirect(url_for("userdashboard"))

        conn.execute("""INSERT INTO applications (user_id, job_id, name, email, cover_letter, resume, status, applied_on)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                     (session["user_id"], job_id, name, email, cover, resume_filename, "Pending", applied_on))
        conn.commit()
        conn.close()
        flash("Application submitted successfully.", "success")
        return redirect(url_for("userdashboard"))

    # GET: if profile missing or no resume, prompt user to complete profile first
    if not profile_d or not profile_d.get("resume"):
        conn.close()
        flash("Please complete your profile and upload a resume before applying.", "warning")
        return redirect(url_for("profile"))

    conn.close()
    # render confirmation page pre-filled with profile info
    return render_template("applyjob.html", job=job, profile=profile_d)

# Applied jobs (user view)
@app.route("/appliedjobs")
@require_login
def appliedjobs():
    conn = get_conn()
    rows = conn.execute("""SELECT a.*, j.title AS title, j.company AS company, j.location AS location
                           FROM applications a LEFT JOIN jobs j ON a.job_id=j.id
                           WHERE a.user_id=? ORDER BY a.applied_on DESC""", (session["user_id"],)).fetchall()
    conn.close()
    apps = rows_to_dicts(rows)
    for a in apps:
        a["applied_on"] = a.get("applied_on") or ""
    return render_template("appliedjobs.html", applications=apps)

# Serve uploads (admin download)
@app.route("/uploads/<filename>")
@require_admin
def admin_download_resume(filename):
    safe = secure_filename(filename)
    if safe != filename:
        abort(404)
    path = os.path.join(app.config["UPLOAD_FOLDER"], safe)
    if not os.path.exists(path):
        flash("File not found.", "warning")
        return redirect(url_for("admindashboard"))
    return send_from_directory(app.config["UPLOAD_FOLDER"], safe, as_attachment=True)

# Public route for user to download their own resume
@app.route("/uploads/public/<filename>")
@require_login
def uploaded_file_public(filename):
    safe = secure_filename(filename)
    if safe != filename:
        abort(404)
    conn = get_conn()
    app_row = conn.execute("SELECT * FROM applications WHERE resume=? AND user_id=?", (safe, session["user_id"])).fetchone()
    conn.close()
    if not app_row:
        flash("Not authorized to access this file.", "danger")
        return redirect(url_for("userdashboard"))
    return send_from_directory(app.config["UPLOAD_FOLDER"], safe, as_attachment=True)

# ---------- Run ----------
if __name__ == "__main__":
    init_db()
    print("Default admin: admin@jobportal.com / admin123 (change password after first login)")
    app.run(debug=True)