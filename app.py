import os
import re
import secrets
import sqlite3
import subprocess
import tempfile
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Dict, Tuple

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "quantforces.db"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", secrets.token_hex(32)),
    MAX_CONTENT_LENGTH=256 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

RATE_LIMIT_WINDOW = 60
RATE_LIMIT_MAX = 30
_rate_bucket = defaultdict(deque)

LANGUAGE_CONFIG: Dict[str, Dict[str, str]] = {
    "python": {"ext": "py", "run": ["python3", "{src}"]},
    "javascript": {"ext": "js", "run": ["node", "{src}"]},
    "cpp17": {
        "ext": "cpp",
        "compile": ["g++", "-std=c++17", "-O2", "{src}", "-o", "{exe}"],
        "run": ["{exe}"],
    },
    "java17": {
        "ext": "java",
        "compile": ["javac", "{src}"],
        "run": ["java", "-cp", "{dir}", "Main"],
        "filename": "Main.java",
    },
    "go": {
        "ext": "go",
        "compile": ["go", "build", "-o", "{exe}", "{src}"],
        "run": ["{exe}"],
    },
    "rust": {
        "ext": "rs",
        "compile": ["rustc", "{src}", "-O", "-o", "{exe}"],
        "run": ["{exe}"],
    },
}


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS problems (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            statement TEXT NOT NULL,
            input_spec TEXT NOT NULL,
            output_spec TEXT NOT NULL,
            sample_input TEXT NOT NULL,
            sample_output TEXT NOT NULL,
            hidden_input TEXT NOT NULL,
            hidden_output TEXT NOT NULL,
            time_limit REAL NOT NULL DEFAULT 2.0,
            memory_limit_mb INTEGER NOT NULL DEFAULT 256,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            problem_id INTEGER NOT NULL,
            handle TEXT NOT NULL,
            language TEXT NOT NULL,
            source_code TEXT NOT NULL,
            verdict TEXT NOT NULL,
            details TEXT,
            runtime_ms INTEGER,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(problem_id) REFERENCES problems(id)
        );
        """
    )
    db.commit()


@app.before_request
def bootstrap_and_security() -> None:
    init_db()
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    if request.method == "POST":
        token = request.form.get("csrf_token", "")
        if not secrets.compare_digest(token, session["csrf_token"]):
            abort(400, "Invalid CSRF token")


@app.after_request
def secure_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self';"
    return response


def enforce_rate_limit(bucket: str) -> None:
    key = f"{request.remote_addr}:{bucket}"
    now = time.time()
    q = _rate_bucket[key]
    while q and now - q[0] > RATE_LIMIT_WINDOW:
        q.popleft()
    if len(q) >= RATE_LIMIT_MAX:
        abort(429, "Too many requests, please slow down.")
    q.append(now)


def normalize_output(value: str) -> str:
    return "\n".join(line.rstrip() for line in value.strip().splitlines())


def _format_cmd(parts, src: Path, exe: Path, workdir: Path):
    return [p.format(src=str(src), exe=str(exe), dir=str(workdir)) for p in parts]


def judge_submission(language: str, source_code: str, test_input: str, expected_output: str, time_limit: float) -> Tuple[str, str, int]:
    cfg = LANGUAGE_CONFIG.get(language)
    if not cfg:
        return "Rejected", "Language is not supported.", 0

    with tempfile.TemporaryDirectory(prefix="quantforces_") as tmp:
        workdir = Path(tmp)
        filename = cfg.get("filename", f"Main.{cfg['ext']}")
        src = workdir / filename
        exe = workdir / "program.out"
        src.write_text(source_code, encoding="utf-8")

        try:
            if "compile" in cfg:
                compile_cmd = _format_cmd(cfg["compile"], src, exe, workdir)
                c = subprocess.run(
                    compile_cmd,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    cwd=workdir,
                )
                if c.returncode != 0:
                    return "Compilation Error", (c.stderr or c.stdout)[:2000], 0

            run_cmd = _format_cmd(cfg["run"], src, exe, workdir)
            start = time.perf_counter()
            run = subprocess.run(
                run_cmd,
                input=test_input,
                capture_output=True,
                text=True,
                timeout=max(1, int(time_limit) + 1),
                cwd=workdir,
            )
            elapsed = int((time.perf_counter() - start) * 1000)
        except subprocess.TimeoutExpired:
            return "Time Limit Exceeded", "Execution exceeded time limit.", int(time_limit * 1000)
        except Exception as exc:
            return "Runtime Error", f"Execution failed safely: {exc}", 0

        if run.returncode != 0:
            return "Runtime Error", (run.stderr or run.stdout)[:2000], elapsed

        if normalize_output(run.stdout) != normalize_output(expected_output):
            return "Wrong Answer", "Output differs from expected answer.", elapsed

        return "Accepted", "All checks passed.", elapsed


@app.context_processor
def inject_helpers():
    return {"csrf_token": session.get("csrf_token", ""), "languages": LANGUAGE_CONFIG.keys()}


@app.route("/")
def index():
    db = get_db()
    problems = db.execute(
        "SELECT id, title, created_at FROM problems ORDER BY id DESC"
    ).fetchall()
    latest = db.execute(
        """
        SELECT s.id, s.handle, s.language, s.verdict, s.created_at, p.title
        FROM submissions s
        JOIN problems p ON p.id = s.problem_id
        ORDER BY s.id DESC LIMIT 8
        """
    ).fetchall()
    return render_template("index.html", problems=problems, latest=latest)


@app.route("/problems/new", methods=["GET", "POST"])
def new_problem():
    if request.method == "POST":
        enforce_rate_limit("new_problem")
        title = request.form.get("title", "").strip()
        statement = request.form.get("statement", "").strip()
        input_spec = request.form.get("input_spec", "").strip()
        output_spec = request.form.get("output_spec", "").strip()
        sample_input = request.form.get("sample_input", "").strip()
        sample_output = request.form.get("sample_output", "").strip()
        hidden_input = request.form.get("hidden_input", "").strip()
        hidden_output = request.form.get("hidden_output", "").strip()
        time_limit = float(request.form.get("time_limit", "2") or 2)
        memory_limit = int(request.form.get("memory_limit", "256") or 256)

        if not all([title, statement, input_spec, output_spec, sample_input, sample_output, hidden_input, hidden_output]):
            flash("Please complete all fields.", "error")
            return render_template("new_problem.html")

        if len(title) > 120 or len(statement) > 12000:
            flash("Input is too large.", "error")
            return render_template("new_problem.html")

        db = get_db()
        db.execute(
            """
            INSERT INTO problems (
                title, statement, input_spec, output_spec,
                sample_input, sample_output, hidden_input, hidden_output,
                time_limit, memory_limit_mb
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                title,
                statement,
                input_spec,
                output_spec,
                sample_input,
                sample_output,
                hidden_input,
                hidden_output,
                max(0.5, min(6.0, time_limit)),
                max(64, min(1024, memory_limit)),
            ),
        )
        db.commit()
        flash("Problem created.", "success")
        return redirect(url_for("index"))

    return render_template("new_problem.html")


@app.route("/problems/<int:problem_id>", methods=["GET", "POST"])
def problem_detail(problem_id: int):
    db = get_db()
    problem = db.execute("SELECT * FROM problems WHERE id = ?", (problem_id,)).fetchone()
    if not problem:
        abort(404)

    if request.method == "POST":
        enforce_rate_limit("submit")
        handle = re.sub(r"[^A-Za-z0-9_\-]", "", request.form.get("handle", "").strip())[:30]
        language = request.form.get("language", "")
        source = request.form.get("source_code", "")

        if not handle:
            flash("Handle is required.", "error")
            return render_template("problem_detail.html", problem=problem)
        if language not in LANGUAGE_CONFIG:
            flash("Unsupported language selected.", "error")
            return render_template("problem_detail.html", problem=problem)
        if len(source) < 5 or len(source) > 100000:
            flash("Source code length out of bounds.", "error")
            return render_template("problem_detail.html", problem=problem)

        verdict, details, runtime_ms = judge_submission(
            language,
            source,
            problem["hidden_input"],
            problem["hidden_output"],
            problem["time_limit"],
        )

        db.execute(
            """
            INSERT INTO submissions (problem_id, handle, language, source_code, verdict, details, runtime_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (problem_id, handle, language, source, verdict, details, runtime_ms),
        )
        db.commit()
        flash(f"Submission judged: {verdict}", "success" if verdict == "Accepted" else "error")
        return redirect(url_for("problem_detail", problem_id=problem_id))

    submissions = db.execute(
        """
        SELECT id, handle, language, verdict, runtime_ms, created_at
        FROM submissions
        WHERE problem_id = ?
        ORDER BY id DESC LIMIT 20
        """,
        (problem_id,),
    ).fetchall()
    return render_template("problem_detail.html", problem=problem, submissions=submissions)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
