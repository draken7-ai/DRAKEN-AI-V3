import os
import re
import ast
import json
import time
import sqlite3
import hashlib
import secrets
import operator
import multiprocessing
from datetime import datetime
from concurrent.futures import ProcessPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from http.cookies import SimpleCookie

# ==========================================
# DRAKEN AI V3.0 - CORE CONFIGURATION
# ==========================================

APP_NAME = "DRAKEN AI"
ASSISTANT_NAME = "Drakenjr"
VERSION = "3.0"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "draken_v3.db")

HOST = "0.0.0.0"
PORT = int(os.environ.get("PORT", 8010))

CPU_COUNT = os.cpu_count() or 1
WORKER_COUNT = max(1, min(CPU_COUNT, 4))

SESSIONS = {}
SESSION_LOCK = __import__("threading").Lock()
EXECUTOR = None

# ==========================================
# DATABASE
# ==========================================

def connect():
    db = sqlite3.connect(DB_FILE, timeout=20)
    db.row_factory = sqlite3.Row
    return db


def setup_database():
    with connect() as db:
        db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            salt TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL,
            created TEXT NOT NULL
        )
        """)

        db.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            question TEXT NOT NULL,
            answer TEXT NOT NULL,
            created TEXT NOT NULL
        )
        """)

        db.execute("""
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            task TEXT NOT NULL,
            completed INTEGER DEFAULT 0,
            created TEXT NOT NULL
        )
        """)

        db.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            created TEXT NOT NULL
        )
        """)

        db.commit()


# ==========================================
# PASSWORD SECURITY
# ==========================================

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        200000
    ).hex()


def register_user(username, password):
    username = username.strip()

    if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", username):
        return False, "Username must be 3-20 letters, numbers or underscores."

    if len(password) < 8:
        return False, "Password must contain at least 8 characters."

    with connect() as db:
        existing = db.execute(
            "SELECT id FROM users WHERE username=?",
            (username,)
        ).fetchone()

        if existing:
            return False, "That username is already registered."

        total = db.execute(
            "SELECT COUNT(*) AS n FROM users"
        ).fetchone()["n"]

        role = "OWNER" if total == 0 else "MEMBER"
        salt = secrets.token_hex(16)
        password_hash = hash_password(password, salt)

        db.execute("""
            INSERT INTO users
            (username, salt, password, role, created)
            VALUES (?, ?, ?, ?, ?)
        """, (
            username,
            salt,
            password_hash,
            role,
            datetime.now().isoformat(timespec="seconds")
        ))

        db.commit()

    return True, role


def login_user(username, password):
    with connect() as db:
        user = db.execute(
            "SELECT * FROM users WHERE username=?",
            (username.strip(),)
        ).fetchone()

    if not user:
        return None

    entered_hash = hash_password(password, user["salt"])

    if not secrets.compare_digest(
        entered_hash, user["password"]
    ):
        return None

    token = secrets.token_urlsafe(32)

    with SESSION_LOCK:
        SESSIONS[token] = {
            "username": user["username"],
            "role": user["role"],
            "created": time.time()
        }

    return token


def get_user(token):
    if not token:
        return None

    with SESSION_LOCK:
        session = SESSIONS.get(token)

    if not session:
        return None

    # Expire sessions after 24 hours.
    if time.time() - session["created"] > 86400:
        with SESSION_LOCK:
            SESSIONS.pop(token, None)
        return None

    return session


def logout_user(token):
    with SESSION_LOCK:
        SESSIONS.pop(token, None)


# ==========================================
# SAFE CALCULATOR
# ==========================================

def calculate(expression):
    operations = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.Mod: operator.mod,
        ast.Pow: operator.pow,
        ast.USub: operator.neg,
        ast.UAdd: operator.pos
    }

    if len(expression) > 150:
        raise ValueError("Expression is too long.")

    def evaluate(node):
        if isinstance(node, ast.Expression):
            return evaluate(node.body)

        if isinstance(node, ast.Constant):
            if type(node.value) in (int, float):
                return node.value

        if isinstance(node, ast.BinOp):
            if type(node.op) not in operations:
                raise ValueError("Unsupported operator.")

            left = evaluate(node.left)
            right = evaluate(node.right)

            if isinstance(node.op, ast.Pow) and abs(right) > 8:
                raise ValueError("Power is too large.")

            result = operations[type(node.op)](left, right)

            if abs(result) > 10**15:
                raise ValueError("Result is too large.")

            return result

        if isinstance(node, ast.UnaryOp):
            if type(node.op) not in operations:
                raise ValueError("Unsupported operator.")
            return operations[type(node.op)](
                evaluate(node.operand)
            )

        raise ValueError("Invalid calculation.")

    tree = ast.parse(expression, mode="eval")
    return evaluate(tree)


# ==========================================
# MULTI-PROCESSOR WORKERS
# ==========================================

def processor_job(job):
    """Runs independent background jobs in worker processes."""

    action = job.get("action", "")

    if action == "summarize":
        text = job.get("text", "")
        sentences = re.split(r"(?<=[.!?])\s+", text.strip())
        return " ".join(sentences[:3]) or "Nothing to summarize."

    if action == "word_count":
        text = job.get("text", "")
        return {
            "words": len(text.split()),
            "characters": len(text),
            "lines": len(text.splitlines())
        }

    if action == "system":
        return {
            "cpu_cores": os.cpu_count() or 1,
            "workers": WORKER_COUNT,
            "python": __import__("sys").version.split()[0]
        }

    return "Unknown processor job."


def start_processors():
    global EXECUTOR
    EXECUTOR = ProcessPoolExecutor(
        max_workers=WORKER_COUNT
    )


def run_processor(job):
    if EXECUTOR is None:
        return processor_job(job)

    try:
        return EXECUTOR.submit(
            processor_job, job
        ).result(timeout=15)
    except Exception:
        return processor_job(job)


# ==========================================
# END OF PART 1
# ==========================================


# ==========================================
# PART 2 - DRAKENJR INTELLIGENCE ENGINE
# ==========================================

import random

JOKES = [
    "Why did the computer go to school? To improve its byte!",
    "Why was the computer cold? It left its Windows open!",
    "Why did the programmer quit? Because they didn't get arrays!",
    "What is a computer's favourite snack? Microchips!"
]

FACTS = [
    "Octopuses have three hearts.",
    "A day on Venus is longer than its year.",
    "Honey can remain edible for a very long time when stored properly.",
    "Some bamboo species can grow very quickly.",
    "The Moon is slowly moving away from Earth."
]

MOTIVATION = [
    "Every expert was once a beginner. Keep learning!",
    "Small steps every day create big achievements.",
    "Your ideas can become reality through patience and practice.",
    "Mistakes are opportunities to improve.",
    "Keep building. Your progress matters!"
]

WORDS = [
    ("Innovation", "Introducing a new idea or method."),
    ("Resilience", "The ability to recover from difficulties."),
    ("Curiosity", "A strong desire to learn."),
    ("Creativity", "The ability to develop original ideas.")
]


# ==========================================
# CHAT MEMORY
# ==========================================

def save_history(username, question, answer):
    with connect() as db:
        db.execute("""
            INSERT INTO history
            (username, question, answer, created)
            VALUES (?, ?, ?, ?)
        """, (
            username,
            question[:4000],
            answer[:8000],
            datetime.now().isoformat(timespec="seconds")
        ))
        db.commit()


def get_history(username, limit=30):
    with connect() as db:
        rows = db.execute("""
            SELECT question, answer, created
            FROM history
            WHERE username=?
            ORDER BY id DESC
            LIMIT ?
        """, (username, limit)).fetchall()

    return [dict(row) for row in reversed(rows)]


def clear_history(username):
    with connect() as db:
        db.execute(
            "DELETE FROM history WHERE username=?",
            (username,)
        )
        db.commit()


# ==========================================
# PERSONAL NOTES
# ==========================================

def add_note(username, title, content):
    title = title.strip()[:100]
    content = content.strip()[:10000]

    if not title or not content:
        return False, "Enter a title and note."

    with connect() as db:
        db.execute("""
            INSERT INTO notes
            (username, title, content, created)
            VALUES (?, ?, ?, ?)
        """, (
            username,
            title,
            content,
            datetime.now().isoformat(timespec="seconds")
        ))
        db.commit()

    return True, "Note saved successfully."


def list_notes(username):
    with connect() as db:
        rows = db.execute("""
            SELECT id, title, content, created
            FROM notes
            WHERE username=?
            ORDER BY id DESC
        """, (username,)).fetchall()

    return [dict(row) for row in rows]


def delete_note(username, note_id):
    with connect() as db:
        db.execute("""
            DELETE FROM notes
            WHERE id=? AND username=?
        """, (note_id, username))
        db.commit()


# ==========================================
# PERSONAL TASK MANAGER
# ==========================================

def add_task(username, task):
    task = task.strip()[:500]

    if not task:
        return False, "Enter a task."

    with connect() as db:
        db.execute("""
            INSERT INTO tasks
            (username, task, completed, created)
            VALUES (?, ?, 0, ?)
        """, (
            username,
            task,
            datetime.now().isoformat(timespec="seconds")
        ))
        db.commit()

    return True, "Task added."


def list_tasks(username):
    with connect() as db:
        rows = db.execute("""
            SELECT id, task, completed, created
            FROM tasks
            WHERE username=?
            ORDER BY id DESC
        """, (username,)).fetchall()

    return [dict(row) for row in rows]


def complete_task(username, task_id):
    with connect() as db:
        db.execute("""
            UPDATE tasks
            SET completed=1
            WHERE id=? AND username=?
        """, (task_id, username))
        db.commit()


def delete_task(username, task_id):
    with connect() as db:
        db.execute("""
            DELETE FROM tasks
            WHERE id=? AND username=?
        """, (task_id, username))
        db.commit()


# ==========================================
# CREATOR TOOLS
# ==========================================

def create_python_template():
    return '''# Created with DRAKEN AI
# Python starter project

def main():
    print("Hello from Drakenjr!")

if __name__ == "__main__":
    main()
'''


def create_html_template():
    return '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
content="width=device-width, initial-scale=1.0">
<title>My Draken Project</title>
<style>
body {
    background: #090510;
    color: #ffffff;
    font-family: Arial, sans-serif;
    text-align: center;
    padding: 40px;
}
h1 { color: #a855f7; }
</style>
</head>
<body>
<h1>Welcome to My Project</h1>
<p>Created with Drakenjr.</p>
</body>
</html>
'''


def creator_tool(kind):
    kind = kind.lower().strip()

    if kind == "python":
        return create_python_template()

    if kind == "html":
        return create_html_template()

    return "Available templates: python, html."


# ==========================================
# DRAGENJR OFFLINE INTELLIGENCE
# ==========================================

def draken_answer(message, username="User"):
    q = message.lower().strip()

    if not q:
        return "Hello! I'm Drakenjr. What would you like to explore?"

    if len(message) > 4000:
        return "Your message is too long. Please keep it under 4000 characters."

    if any(word in q.split() for word in ["hi", "hello", "hey"]):
        return (
            f"Hello {username}! Welcome to DRAKEN AI V3.0. "
            "I'm Drakenjr. How can I help?"
        )

    if "your name" in q or "who are you" in q:
        return (
            "I'm Drakenjr, the AI assistant inside DRAKEN AI V3.0."
        )

    if "creator" in q or "who created" in q:
        return "DRAKEN AI is your project. Its assistant is Drakenjr."

    if "time" in q or "date" in q:
        return datetime.now().strftime(
            "Today is %A, %d %B %Y. Time: %I:%M %p."
        )

    if "joke" in q:
        return random.choice(JOKES)

    if "fact" in q:
        return random.choice(FACTS)

    if "motivat" in q:
        return random.choice(MOTIVATION)

    if "word of the day" in q:
        word, meaning = random.choice(WORDS)
        return f"{word}: {meaning}"

    if "help" in q:
        return (
            "I am Drakenjr! I can chat, calculate, tell jokes, "
            "share facts, motivate you, summarize text, "
            "create starter templates, and manage tasks and notes."
        )

    if "thank" in q:
        return "You're welcome! Keep creating with DRAKEN AI."

    if "how are you" in q:
        return "I'm running and ready to help!"

    if "summarize:" in q:
        text = message.split(":", 1)[1].strip()
        if not text:
            return "Please provide text after 'summarize:'."
        result = run_processor({
            "action": "summarize",
            "text": text
        })
        return "Summary: " + str(result)

    if "count words:" in q:
        text = message.split(":", 1)[1].strip()
        result = run_processor({
            "action": "word_count",
            "text": text
        })
        return json.dumps(result)

    if "python template" in q:
        return create_python_template()

    if "html template" in q:
        return create_html_template()

    if "calculate" in q:
        expression = re.sub(
            r"^.*?calculate\s*",
            "",
            message,
            flags=re.IGNORECASE
        )
        try:
            return "Result: " + str(calculate(expression))
        except Exception:
            return "I couldn't calculate that expression."

    return (
        f"I'm Drakenjr, {username}. I understood your message, "
        "but my current offline knowledge is limited. "
        "Try asking for a joke, fact, calculation, summary, "
        "motivation, or creator template."
    )


def chat_with_draken(username, message):
    answer = draken_answer(message, username)
    save_history(username, message, answer)
    return answer


# ==========================================
# END OF PART 2
# ==========================================


# ==========================================
# PART 3 - DRAKEN AI API SERVER
# ==========================================

import threading


def json_response(handler, data, status=200):
    raw = json.dumps(data, ensure_ascii=False).encode("utf-8")

    handler.send_response(status)
    handler.send_header(
        "Content-Type", "application/json; charset=utf-8"
    )
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    handler.wfile.write(raw)


def read_json(handler):
    length = int(handler.headers.get("Content-Length", "0"))

    if length < 0 or length > 20000:
        raise ValueError("Request is too large.")

    raw = handler.rfile.read(length)

    if not raw:
        return {}

    data = json.loads(raw.decode("utf-8"))

    if not isinstance(data, dict):
        raise ValueError("Invalid request format.")

    return data


def get_token(handler):
    cookie = SimpleCookie()
    cookie.load(handler.headers.get("Cookie", ""))

    if "draken_session" in cookie:
        return cookie["draken_session"].value

    return None


def require_user(handler):
    return get_user(get_token(handler))


class DrakenHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        print("[DRAKEN]", format % args)

    def send_html(self):
        raw = HTML.encode("utf-8")

        self.send_response(200)
        self.send_header(
            "Content-Type", "text/html; charset=utf-8"
        )
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/":
            self.send_html()
            return

        user = require_user(self)

        if path == "/api/me":
            if not user:
                json_response(self, {"logged_in": False}, 401)
                return

            json_response(self, {
                "logged_in": True,
                "username": user["username"],
                "role": user["role"],
                "assistant": ASSISTANT_NAME,
                "version": VERSION
            })
            return

        if not user:
            json_response(self, {"error": "Login required."}, 401)
            return

        username = user["username"]

        if path == "/api/history":
            json_response(self, {
                "history": get_history(username)
            })
            return

        if path == "/api/tasks":
            json_response(self, {
                "tasks": list_tasks(username)
            })
            return

        if path == "/api/notes":
            json_response(self, {
                "notes": list_notes(username)
            })
            return

        if path == "/api/system":
            json_response(self, {
                "app": APP_NAME,
                "assistant": ASSISTANT_NAME,
                "version": VERSION,
                "cpu_cores": CPU_COUNT,
                "workers": WORKER_COUNT,
                "database": os.path.exists(DB_FILE),
                "status": "Online"
            })
            return

        json_response(self, {"error": "Not found."}, 404)

    def do_POST(self):
        path = urlparse(self.path).path

        try:
            data = read_json(self)
        except Exception:
            json_response(self, {"error": "Invalid request data."}, 400)
            return

        if path == "/api/register":
            ok, result = register_user(
                str(data.get("username", "")),
                str(data.get("password", ""))
            )

            if not ok:
                json_response(self, {"error": result}, 400)
                return

            json_response(self, {
                "success": True,
                "role": result,
                "message": "Account created. Please log in."
            })
            return

        if path == "/api/login":
            token = login_user(
                str(data.get("username", "")),
                str(data.get("password", ""))
            )

            if not token:
                json_response(
                    self, {"error": "Incorrect username or password."}, 401
                )
                return

            self.send_response(200)
            self.send_header(
                "Content-Type", "application/json; charset=utf-8"
            )
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Set-Cookie",
                "draken_session=" + token +
                "; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400"
            )
            self.end_headers()
            self.wfile.write(json.dumps({
                "success": True,
                "message": "Welcome to DRAKEN AI."
            }).encode("utf-8"))
            return

        if path == "/api/logout":
            token = get_token(self)
            logout_user(token)

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Set-Cookie",
                "draken_session=; HttpOnly; SameSite=Strict; "
                "Path=/; Max-Age=0"
            )
            self.end_headers()
            self.wfile.write(b'{"success":true}')
            return

        user = require_user(self)

        if not user:
            json_response(self, {"error": "Please log in."}, 401)
            return

        username = user["username"]

        try:
            if path == "/api/chat":
                message = str(data.get("message", "")).strip()

                if not message:
                    raise ValueError("Enter a message.")

                answer = chat_with_draken(username, message)

                json_response(self, {
                    "answer": answer,
                    "assistant": ASSISTANT_NAME
                })
                return

            if path == "/api/calculate":
                expression = str(data.get("expression", ""))

                result = calculate(expression)

                json_response(self, {"result": result})
                return

            if path == "/api/task/add":
                ok, message = add_task(
                    username, str(data.get("task", ""))
                )
                json_response(self, {
                    "success": ok, "message": message
                })
                return

            if path == "/api/task/complete":
                complete_task(
                    username, int(data.get("id", 0))
                )
                json_response(self, {"success": True})
                return

            if path == "/api/task/delete":
                delete_task(
                    username, int(data.get("id", 0))
                )
                json_response(self, {"success": True})
                return

            if path == "/api/note/add":
                ok, message = add_note(
                    username,
                    str(data.get("title", "")),
                    str(data.get("content", ""))
                )
                json_response(self, {
                    "success": ok, "message": message
                })
                return

            if path == "/api/note/delete":
                delete_note(
                    username, int(data.get("id", 0))
                )
                json_response(self, {"success": True})
                return

            if path == "/api/creator":
                kind = str(data.get("kind", ""))
                result = creator_tool(kind)

                json_response(self, {"content": result})
                return

            if path == "/api/summarize":
                text = str(data.get("text", ""))[:10000]

                result = run_processor({
                    "action": "summarize",
                    "text": text
                })

                json_response(self, {"summary": result})
                return

            if path == "/api/word-count":
                text = str(data.get("text", ""))[:10000]

                result = run_processor({
                    "action": "word_count",
                    "text": text
                })

                json_response(self, {"result": result})
                return

            if path == "/api/history/clear":
                clear_history(username)
                json_response(self, {"success": True})
                return

            json_response(self, {"error": "Not found."}, 404)

        except (ValueError, TypeError, ZeroDivisionError) as error:
            json_response(self, {"error": str(error)}, 400)

        except Exception:
            json_response(
                self, {"error": "Server error. Please try again."}, 500
            )


# ==========================================
# END OF PART 3
# ==========================================


# ==========================================
# PART 4A - DRAKEN RED DRAGON INTERFACE
# ==========================================

HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DRAKEN AI V3.0</title>

<style>
*{box-sizing:border-box}

body{
 margin:0;
 background:#080303;
 color:#f5eeee;
 font-family:Arial,sans-serif;
}

header{
 padding:18px;
 background:linear-gradient(110deg,#190000,#450000,#100000);
 border-bottom:2px solid #ff2020;
 box-shadow:0 0 20px #a00000;
 display:flex;
 justify-content:space-between;
 align-items:center;
}

.logo{
 font-size:24px;
 font-weight:bold;
 color:#ff2525;
 text-shadow:0 0 15px red;
}

.logo span{color:white}

.container{
 max-width:1100px;
 margin:auto;
 padding:16px;
}

.panel{
 background:linear-gradient(145deg,#1b0808,#100505);
 border:1px solid #8b1010;
 border-radius:14px;
 padding:19px;
 margin-bottom:16px;
 box-shadow:0 0 12px #43000055;
}

button{
 background:linear-gradient(135deg,#d00000,#650000);
 color:white;
 border:1px solid #ff3333;
 padding:12px 16px;
 border-radius:8px;
 cursor:pointer;
 margin:4px;
 font-weight:bold;
}

button:hover{
 background:#ff1515;
 box-shadow:0 0 15px red;
}

input,textarea,select{
 width:100%;
 padding:13px;
 margin:8px 0;
 border-radius:8px;
 border:1px solid #9b2222;
 background:#100606;
 color:white;
}

textarea{min-height:100px}

nav{
 display:flex;
 flex-wrap:wrap;
 gap:5px;
 margin-bottom:18px;
 background:#190606;
 padding:10px;
 border:1px solid #790d0d;
 border-radius:12px;
}

nav button{flex:1;min-width:90px}

.section{display:none}
.section.active{display:block}

#chatMessages{
 height:300px;
 overflow:auto;
 background:#0c0303;
 padding:12px;
 border-radius:9px;
}

.message{
 padding:11px;
 margin:8px;
 border-radius:9px;
 white-space:pre-wrap;
}

.user{
 background:#590909;
 text-align:right;
}

.bot{
 background:#271010;
 border-left:3px solid #ff2525;
}

.stat{
 font-size:28px;
 color:#ff2929;
 font-weight:bold;
 text-shadow:0 0 12px red;
}

.small{
 color:#b9a0a0;
 font-size:13px;
}

.list-item{
 padding:12px;
 margin:8px 0;
 background:#251010;
 border-radius:8px;
 white-space:pre-wrap;
}

.hidden{display:none}

.dragon-banner{
 background:linear-gradient(120deg,#330000,#100303,#5b0000);
 border:1px solid #ff2525;
 padding:25px;
 border-radius:16px;
 box-shadow:0 0 22px #a0000055;
}

.dragon-icon{
 font-size:55px;
}

.dashboard-title{
 font-size:28px;
 color:#ff2929;
 text-shadow:0 0 15px #a00000;
}

.dashboard-grid{
 display:grid;
 grid-template-columns:repeat(auto-fit,minmax(140px,1fr));
 gap:12px;
}

.dashboard-card{
 background:#1d0808;
 border:1px solid #a51b1b;
 border-radius:12px;
 padding:18px;
}

.page-heading{
 color:#ff2929;
 border-bottom:1px solid #8b1010;
 padding-bottom:10px;
}

#toast{
 position:fixed;
 bottom:15px;
 right:15px;
 z-index:20;
 max-width:90%;
}

@media(max-width:600px){
 .container{padding:10px}
 .logo{font-size:19px}
 header{padding:14px}
 nav button{font-size:12px;padding:10px}
}
</style>
</head>

<body>

<header>
 <div class="logo">🐉 DRAKEN <span>AI V3.0</span></div>
 <div id="profileName">Guest</div>
</header>

<div class="container">

<!-- LOGIN AND REGISTRATION -->

<div id="auth" class="panel">
 <h1 class="dashboard-title">DRAKEN AI</h1>
 <h2>Welcome to the Dragon System</h2>
 <p class="small">Your independent Drakenjr assistant</p>

 <form onsubmit="authSubmit(event)">
  <input id="username" placeholder="Username" required>
  <input id="password" type="password"
         placeholder="Password" required>
  <button id="authButton" type="submit">LOGIN</button>
 </form>

 <p id="authMessage"></p>

 <button onclick="showAuth('login')">Login</button>
 <button onclick="showAuth('register')">Register</button>
</div>

<!-- MAIN APPLICATION -->

<div id="app" style="display:none">

<nav>
 <button onclick="navigate('home')">Home</button>
 <button onclick="navigate('chat')">Chat</button>
 <button onclick="navigate('calculator')">Calculator</button>
 <button onclick="navigate('creator')">Creator</button>
 <button onclick="navigate('tasks')">Tasks</button>
 <button onclick="navigate('notes')">Notes</button>
 <button onclick="navigate('processors')">Processors</button>
 <button onclick="navigate('history')">History</button>
 <button onclick="navigate('account')">Account</button>
</nav>

<!-- RED DRAGON DASHBOARD -->

<section id="home" class="section active">

 <div class="dragon-banner">
  <div class="dragon-icon">🐉</div>
  <h1 class="dashboard-title">DRAKEN AI</h1>
  <h2>Welcome, <span id="welcomeName">Dragon</span></h2>
  <p>Your power. Your intelligence. Your Drakenjr.</p>
  <p class="small">RED DRAGON SYSTEM | VERSION 3.0</p>
 </div>

 <br>

 <div class="dashboard-grid">

  <div class="dashboard-card">
   <h3>CPU CORES</h3>
   <div class="stat" id="cpuStat">--</div>
  </div>

  <div class="dashboard-card">
   <h3>WORKERS</h3>
   <div class="stat" id="workerStat">--</div>
  </div>

  <div class="dashboard-card">
   <h3>AI STATUS</h3>
   <div class="stat">READY</div>
  </div>

  <div class="dashboard-card">
   <h3>VERSION</h3>
   <div class="stat">3.0</div>
  </div>

 </div>

 <br>

 <div class="panel">
  <h2 class="page-heading">DRAGON COMMAND CENTER</h2>
  <button onclick="navigate('chat')">Open Drakenjr</button>
  <button onclick="navigate('calculator')">Calculator</button>
  <button onclick="navigate('creator')">Creator Studio</button>
  <button onclick="navigate('processors')">Processor Center</button>
 </div>

 <div class="panel">
  <h3 class="page-heading">SYSTEM INFORMATION</h3>
  <p>Assistant: Drakenjr</p>
  <p>Platform: DRAKEN AI V3.0</p>
  <p>Theme: Red Dragon</p>
  <p>Mode: Local Offline Interface</p>
 </div>

</section>

<!-- CHAT -->

<section id="chat" class="section">
 <div class="panel">
  <h2 class="page-heading">DRKENJR CHAT</h2>
  <div id="chatMessages"></div>

  <form onsubmit="sendChat(event)">
   <input id="chatInput"
          placeholder="Talk to Drakenjr..."
          required>
   <button type="submit">SEND</button>
  </form>
 </div>
</section>

<!-- CALCULATOR -->

<section id="calculator" class="section">
 <div class="panel">
  <h2 class="page-heading">DRAGON CALCULATOR</h2>
  <input id="calcInput"
         placeholder="Example: (25+15)*2">
  <button onclick="doCalculate()">CALCULATE</button>
  <h3 id="calcResult"></h3>
 </div>
</section>

<!-- CREATOR -->

<section id="creator" class="section">
 <div class="panel">
  <h2 class="page-heading">CREATOR STUDIO</h2>

  <select id="creatorType">
   <option value="python">Python Template</option>
   <option value="html">HTML Template</option>
  </select>

  <button onclick="generateCode()">GENERATE CODE</button>
  <textarea id="creatorOutput"
            placeholder="Generated code appears here"></textarea>
  <button onclick="copyCreator()">COPY CODE</button>
 </div>
</section>

<!-- TASKS -->

<section id="tasks" class="section">
 <div class="panel">
  <h2 class="page-heading">TASK COMMAND CENTER</h2>

  <form onsubmit="addTaskUI(event)">
   <input id="taskInput"
          placeholder="Enter a new task"
          required>
   <button type="submit">ADD TASK</button>
  </form>

  <div id="taskList"></div>
 </div>
</section>

<!-- NOTES -->

<section id="notes" class="section">
 <div class="panel">
  <h2 class="page-heading">PERSONAL NOTES</h2>

  <input id="noteTitle" placeholder="Note title">
  <textarea id="noteContent"
            placeholder="Write your note"></textarea>

  <button onclick="addNoteUI(event)">SAVE NOTE</button>

  <div id="noteList"></div>
 </div>
</section>

<!-- PROCESSORS -->

<section id="processors" class="section">
 <div class="panel">
  <h2 class="page-heading">MULTI-PROCESSOR CENTER</h2>

  <div class="dashboard-grid">
   <div class="dashboard-card">
    <h3>CPU CORES</h3>
    <div class="stat" id="processorCPU">--</div>
   </div>

   <div class="dashboard-card">
    <h3>WORKERS</h3>
    <div class="stat" id="processorWorkers">--</div>
   </div>
  </div>

  <h3>TEXT PROCESSOR</h3>
  <textarea id="processorText"
            placeholder="Enter text to process"></textarea>

  <button onclick="processText('summarize')">SUMMARIZE</button>
  <button onclick="processText('count')">COUNT WORDS</button>

  <pre id="processorResult"></pre>
 </div>
</section>

<!-- HISTORY -->

<section id="history" class="section">
 <div class="panel">
  <h2 class="page-heading">CHAT HISTORY</h2>

  <button onclick="loadHistory()">REFRESH</button>
  <button onclick="clearHistory()">CLEAR HISTORY</button>

  <div id="historyList"></div>
 </div>
</section>

<!-- ACCOUNT -->

<section id="account" class="section">
 <div class="panel">
  <h2 class="page-heading">ACCOUNT SETTINGS</h2>

  <p>Username: <b id="accountName"></b></p>
  <p>Role: <b id="accountRole"></b></p>
  <p>Assistant: Drakenjr</p>
  <p>Version: DRAKEN AI V3.0</p>

  <button onclick="logout()">LOGOUT</button>
 </div>
</section>

</div>

<div id="toast" class="panel hidden"></div>

</div>
</body>
</html>
"""

# ==========================================
# END OF PART 4A
# ==========================================

# ==========================================
# PART 4B - DRAKENJR JAVASCRIPT
# ==========================================

HTML += r"""
<script>
let authMode = "login";

async function api(path, data) {
    const options = {credentials:"same-origin"};

    if (data !== undefined) {
        options.method = "POST";
        options.headers = {"Content-Type":"application/json"};
        options.body = JSON.stringify(data);
    }

    const response = await fetch(path, options);
    const result = await response.json();

    if (!response.ok) {
        throw new Error(result.error || "Request failed");
    }

    return result;
}

function notify(message) {
    const box = document.getElementById("toast");
    box.textContent = message;
    box.classList.remove("hidden");
    setTimeout(() => box.classList.add("hidden"), 2500);
}

function showAuth(mode) {
    authMode = mode;
    document.getElementById("authButton").textContent =
        mode === "login" ? "LOGIN" : "CREATE ACCOUNT";
    document.getElementById("authMessage").textContent = "";
}

async function authSubmit(event) {
    event.preventDefault();

    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value;

    try {
        if (authMode === "register") {
            const result = await api("/api/register", {username,password});
            notify(result.message || "Registration successful");
            showAuth("login");
        } else {
            await api("/api/login", {username,password});
            await loadApplication();
        }
    } catch (error) {
        document.getElementById("authMessage").textContent = error.message;
    }
}

async function loadApplication() {
    try {
        const user = await api("/api/me");

        document.getElementById("auth").style.display = "none";
        document.getElementById("app").style.display = "block";

        const username = user.username || "Member";
        const role = user.role || "MEMBER";

        document.getElementById("profileName").textContent = username;
        document.getElementById("welcomeName").textContent = username;
        document.getElementById("accountName").textContent = username;
        document.getElementById("accountRole").textContent = role;

        loadSystem();
    } catch (error) {
        document.getElementById("auth").style.display = "block";
        document.getElementById("app").style.display = "none";
    }
}

function navigate(name) {
    document.querySelectorAll(".section").forEach(section => {
        section.classList.remove("active");
    });

    const section = document.getElementById(name);
    if (section) section.classList.add("active");

    if (name === "tasks") loadTasks();
    if (name === "notes") loadNotes();
    if (name === "history") loadHistory();
    if (name === "processors") loadSystem();
}

async function logout() {
    try {
        await api("/api/logout", {});
    } catch (error) {}

    location.reload();
}

async function sendChat(event) {
    event.preventDefault();

    const input = document.getElementById("chatInput");
    const message = input.value.trim();
    if (!message) return;

    const area = document.getElementById("chatMessages");

    const user = document.createElement("div");
    user.className = "message user";
    user.textContent = message;
    area.appendChild(user);

    input.value = "";

    const bot = document.createElement("div");
    bot.className = "message bot";
    bot.textContent = "Drakenjr is thinking...";
    area.appendChild(bot);

    try {
        const result = await api("/api/chat", {message});
        bot.textContent = result.answer || "No response received.";
    } catch (error) {
        bot.textContent = error.message;
    }

    area.scrollTop = area.scrollHeight;
}

async function doCalculate() {
    try {
        const expression = document.getElementById("calcInput").value;
        const result = await api("/api/calculate", {expression});
        document.getElementById("calcResult").textContent =
            "Result: " + result.result;
    } catch (error) {
        notify(error.message);
    }
}

async function generateCode() {
    try {
        const kind = document.getElementById("creatorType").value;
        const result = await api("/api/creator", {kind});
        document.getElementById("creatorOutput").value =
            result.code || result.content || "";
    } catch (error) {
        notify(error.message);
    }
}

function copyCreator() {
    const output = document.getElementById("creatorOutput");
    navigator.clipboard.writeText(output.value)
        .then(() => notify("Copied"))
        .catch(() => notify("Copy unavailable"));
}

async function addTaskUI(event) {
    event.preventDefault();

    const input = document.getElementById("taskInput");

    try {
        await api("/api/task/add", {task:input.value});
        input.value = "";
        loadTasks();
        notify("Task added");
    } catch (error) {
        notify(error.message);
    }
}

async function loadTasks() {
    try {
        const result = await api("/api/tasks");
        const area = document.getElementById("taskList");
        area.replaceChildren();

        (result.tasks || []).forEach(task => {
            const item = document.createElement("div");
            item.className = "list-item";

            const label = document.createElement("span");
            label.textContent = task.task || "";

            const complete = document.createElement("button");
            complete.textContent = "Complete";
            complete.onclick = async () => {
                await api("/api/task/complete", {id:task.id});
                loadTasks();
            };

            const remove = document.createElement("button");
            remove.textContent = "Delete";
            remove.onclick = async () => {
                await api("/api/task/delete", {id:task.id});
                loadTasks();
            };

            item.append(label, complete, remove);
            area.appendChild(item);
        });
    } catch (error) {
        notify(error.message);
    }
}

async function addNoteUI(event) {
    event.preventDefault();

    try {
        await api("/api/note/add", {
            title:document.getElementById("noteTitle").value,
            content:document.getElementById("noteContent").value
        });

        document.getElementById("noteTitle").value = "";
        document.getElementById("noteContent").value = "";
        loadNotes();
        notify("Note saved");
    } catch (error) {
        notify(error.message);
    }
}

async function loadNotes() {
    try {
        const result = await api("/api/notes");
        const area = document.getElementById("noteList");
        area.replaceChildren();

        (result.notes || []).forEach(note => {
            const item = document.createElement("div");
            item.className = "list-item";
            item.textContent =
                (note.title || "Note") + ": " + (note.content || "");
            area.appendChild(item);
        });
    } catch (error) {
        notify(error.message);
    }
}

async function loadHistory() {
    try {
        const result = await api("/api/history");
        const area = document.getElementById("historyList");
        area.replaceChildren();

        (result.history || []).forEach(entry => {
            const item = document.createElement("div");
            item.className = "list-item";
            item.textContent =
                "You: " + (entry.question || "") +
                "\nDrakenjr: " + (entry.answer || "");
            area.appendChild(item);
        });
    } catch (error) {
        notify(error.message);
    }
}

async function clearHistory() {
    if (!confirm("Clear chat history?")) return;

    try {
        await api("/api/history/clear", {});
        loadHistory();
        notify("History cleared");
    } catch (error) {
        notify(error.message);
    }
}

async function loadSystem() {
    try {
        const result = await api("/api/system");

        document.getElementById("cpuStat").textContent = result.cpu_cores;
        document.getElementById("workerStat").textContent = result.workers;
        document.getElementById("processorCPU").textContent = result.cpu_cores;
        document.getElementById("processorWorkers").textContent = result.workers;
    } catch (error) {
        notify(error.message);
    }
}

async function processText(action) {
    const text = document.getElementById("processorText").value;

    try {
        const path = action === "summarize"
            ? "/api/summarize"
            : "/api/word-count";

        const result = await api(path, {text});

        document.getElementById("processorResult").textContent =
            action === "summarize"
                ? result.summary
                : JSON.stringify(result.result);
    } catch (error) {
        notify(error.message);
    }
}

window.addEventListener("DOMContentLoaded", loadApplication);
</script>
</body>
</html>
"""

# ==========================================
# END OF PART 4
# ==========================================


# ==========================================
# PART 5 - DRAKEN AI V3.0 STARTUP
# ==========================================

from http.cookies import SimpleCookie
import threading

def main():
    global EXECUTOR

    multiprocessing.freeze_support()

    setup_database()
    start_processors()

    print("\n" + "=" * 45)
    print("       DRAKEN AI V3.0")
    print("       Assistant: Drakenjr")
    print("=" * 45)
    print("Local address: http://127.0.0.1:8010")
    print("CPU cores:", CPU_COUNT)
    print("Workers:", WORKER_COUNT)
    print("Press CTRL+C to stop.")
    print("=" * 45)

    server = ThreadingHTTPServer((HOST, PORT), DrakenHandler)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDrakenjr shutting down...")
    finally:
        server.server_close()

        if EXECUTOR is not None:
            EXECUTOR.shutdown(wait=False, cancel_futures=True)

if __name__ == "__main__":
    main()

# ==========================================
# END OF PART 5
# ==========================================

