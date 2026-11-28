
import os
import re
import ast
import json
import time
import math
import psycopg
from database import connect, setup_database
import hashlib
import secrets
import operator
import random
import threading
import multiprocessing

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from http.cookies import SimpleCookie
from concurrent.futures import ProcessPoolExecutor

# ==========================================
# DRAKEN AI V3.1 - CORE CONFIGURATION
# ==========================================

APP_NAME = "draken ai"
ASSISTANT_NAME = "drakenjr"
VERSION = "3.1"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = None

HOST = "0.0.0.0"
PORT = int(os.environ.get("PORT", 8010))

CPU_COUNT = os.cpu_count() or 1
WORKER_COUNT = max(1, min(CPU_COUNT, 4))

SESSIONS = {}
SESSION_LOCK = threading.Lock()
EXECUTOR = None

PASSWORD_ITERATIONS = 310000
SESSION_LIFETIME = 86400

# ==========================================
# POSTGRESQL DATABASE
# ==========================================

# Connection and schema setup are provided by database.py.
# All database operations use Supabase PostgreSQL.

# ==========================================
# PASSWORD SECURITY
# ==========================================

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PASSWORD_ITERATIONS
    ).hex()


# ==========================================
# TIME HELPERS
# ==========================================

def current_time():
    return datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )


print("draken ai v3.1 core loaded")


# ==========================================
# DRAKEN AI V3.1 - ACCOUNT SYSTEM
# ==========================================



def create_user(username, password):
    username = username.strip()

    if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", username):
        return False, "Username must be 3-20 characters."

    if len(password) < 8:
        return False, "Password must be at least 8 characters."

    salt = secrets.token_hex(16)
    password_hash = hash_password(password, salt)

    try:
        with connect() as db:
            db.execute(
                "SELECT pg_advisory_xact_lock(310031)"
            )

            count = db.execute(
                "SELECT COUNT(*) AS total FROM users"
            ).fetchone()["total"]

            role = "BOSS" if count == 0 else "MEMBER"

            db.execute("""
                INSERT INTO users
                (username, salt, password, role, created)
                VALUES (%s, %s, %s, %s, %s)
            """, (
                username,
                salt,
                password_hash,
                role,
                current_time()
            ))

        return True, role

    except psycopg.errors.UniqueViolation:
        return False, "Username already exists."

    except psycopg.Error:
        return False, "Account could not be created."


def login_user(username, password):
    username = username.strip()

    with connect() as db:
        user = db.execute("""
            SELECT username, salt, password, role
            FROM users
            WHERE username = %s
        """, (username,)).fetchone()

    if not user:
        return False, "Invalid username or password."

    submitted_hash = hash_password(password, user["salt"])

    if not secrets.compare_digest(
        submitted_hash,
        user["password"]
    ):
        return False, "Invalid username or password."

    token = secrets.token_urlsafe(32)

    with SESSION_LOCK:
        SESSIONS[token] = {
            "username": user["username"],
            "role": user["role"],
            "expires": time.time() + SESSION_LIFETIME
        }

    return True, token


def get_session(token):
    if not token:
        return None

    with SESSION_LOCK:
        session = SESSIONS.get(token)

        if not session:
            return None

        if session["expires"] < time.time():
            SESSIONS.pop(token, None)
            return None

        return dict(session)


def logout_user(token):
    if not token:
        return

    with SESSION_LOCK:
        SESSIONS.pop(token, None)


def require_boss(session):
    return bool(
        session and session.get("role") == "BOSS"
    )


def require_login(session):
    return bool(session and session.get("username"))


print("draken ai v3.1 account system loaded")


# ==========================================
# DRAKEN AI V3.1 - AI CORE
# ==========================================

JOKES = [
    "Why did the computer get cold? It left its Windows open!",
    "Why do programmers prefer dark mode? Because light attracts bugs!",
    "Why was the math book sad? It had too many problems!"
]

FACTS = [
    "The human brain contains billions of neurons.",
    "Octopuses have three hearts.",
    "A day on Venus is longer than its year.",
    "Honeybees communicate using movements called waggle dances."
]

MOTIVATION = [
    "Small progress every day creates big results.",
    "Every expert was once a beginner.",
    "Keep learning, keep building, keep improving.",
    "Your next attempt can teach you something valuable."
]

VOCABULARY = [
    {
        "word": "Resilient",
        "meaning": "Able to recover after difficulties.",
        "example": "She remained resilient while learning programming.",
        "type": "Adjective"
    },
    {
        "word": "Innovate",
        "meaning": "To introduce a new idea or method.",
        "example": "Developers innovate by solving problems.",
        "type": "Verb"
    },
    {
        "word": "Curious",
        "meaning": "Eager to learn or discover something.",
        "example": "A curious student asks useful questions.",
        "type": "Adjective"
    }
]


def safe_calculate(expression):
    allowed = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.FloorDiv: operator.floordiv,
        ast.Mod: operator.mod,
        ast.Pow: operator.pow,
        ast.USub: operator.neg,
        ast.UAdd: operator.pos
    }

    try:
        tree = ast.parse(expression, mode="eval")

        def evaluate(node):
            if isinstance(node, ast.Expression):
                return evaluate(node.body)

            if isinstance(node, ast.Constant):
                if isinstance(node.value, (int, float)):
                    return node.value
                raise ValueError("Invalid number")

            if isinstance(node, ast.BinOp):
                if type(node.op) not in allowed:
                    raise ValueError("Operator not allowed")

                left = evaluate(node.left)
                right = evaluate(node.right)

                if isinstance(node.op, ast.Pow):
                    if abs(right) > 10:
                        raise ValueError("Power limit exceeded")

                result = allowed[type(node.op)](left, right)

                if abs(result) > 10**100:
                    raise ValueError("Result too large")

                return result

            if isinstance(node, ast.UnaryOp):
                if type(node.op) not in allowed:
                    raise ValueError("Operator not allowed")
                return allowed[type(node.op)](
                    evaluate(node.operand)
                )

            raise ValueError("Invalid expression")

        result = evaluate(tree)

        if not math.isfinite(float(result)):
            raise ValueError("Invalid result")

        return str(result)

    except ZeroDivisionError:
        return "Cannot divide by zero."

    except Exception:
        return "Invalid calculation."


def drakenjr_reply(message, username="User"):
    text = message.strip()
    lower = text.lower()

    if not text:
        return "Please enter a message."

    if any(word in lower for word in ["hello", "hi", "hey"]):
        return (
            f"Hello {username}! I am drakenjr, "
            "your draken ai assistant. How can I help?"
        )

    if "your name" in lower:
        return "I am drakenjr, the AI assistant of draken ai v3.1."

    if "joke" in lower:
        return random.choice(JOKES)

    if "fact" in lower:
        return random.choice(FACTS)

    if "motivat" in lower:
        return random.choice(MOTIVATION)

    if "word of the day" in lower or "vocabulary" in lower:
        word = random.choice(VOCABULARY)
        return (
            f"{word['word']} ({word['type']}): "
            f"{word['meaning']} Example: {word['example']}"
        )

    if lower.startswith("calculate "):
        expression = text[10:].strip()
        return "Result: " + safe_calculate(expression)

    if "thank" in lower:
        return "You're welcome! What would you like to work on next?"

    if "help" in lower:
        return (
            "I can help with greetings, calculations, jokes, "
            "facts, motivation and vocabulary. "
            "Advanced AI features require a configured AI provider."
        )

    return (
        "I understand your message. My basic offline engine is "
        "still developing. Advanced conversation and reasoning "
        "will be connected through an AI provider."
    )


print("draken ai v3.1 AI core loaded")


# ==========================================
# DRAKEN AI V3.1 - SMART TOOLS
# ==========================================

def save_history(username, question, answer):
    with connect() as db:
        db.execute("""
            INSERT INTO history
            (username, question, answer, created)
            VALUES (%s, %s, %s, %s)
        """, (username, question, answer, current_time()))


def get_history(username, limit=50):
    with connect() as db:
        rows = db.execute("""
            SELECT id, question, answer, created
            FROM history
            WHERE username = %s
            ORDER BY id DESC
            LIMIT %s
        """, (username, limit)).fetchall()

    return [dict(row) for row in rows]


def clear_history(username):
    with connect() as db:
        db.execute(
            "DELETE FROM history WHERE username = %s",
            (username,)
        )


def add_task(username, task):
    task = task.strip()

    if not task:
        return False, "Task cannot be empty."

    with connect() as db:
        cursor = db.execute("""
            INSERT INTO tasks
            (username, task, completed, created)
            VALUES (%s, %s, 0, %s)
            RETURNING id
        """, (username, task, current_time()))

        return True, cursor.fetchone()["id"]


def get_tasks(username):
    with connect() as db:
        rows = db.execute("""
            SELECT id, task, completed, created
            FROM tasks
            WHERE username = %s
            ORDER BY completed ASC, id DESC
        """, (username,)).fetchall()

    return [dict(row) for row in rows]


def complete_task(username, task_id):
    with connect() as db:
        cursor = db.execute("""
            UPDATE tasks
            SET completed = 1
            WHERE id = %s AND username = %s
        """, (task_id, username))

        return cursor.rowcount > 0


def delete_task(username, task_id):
    with connect() as db:
        cursor = db.execute("""
            DELETE FROM tasks
            WHERE id = %s AND username = %s
        """, (task_id, username))

        return cursor.rowcount > 0


def add_note(username, title, content):
    title = title.strip()
    content = content.strip()

    if not title or not content:
        return False, "Title and content are required."

    with connect() as db:
        cursor = db.execute("""
            INSERT INTO notes
            (username, title, content, created)
            VALUES (%s, %s, %s, %s)
            RETURNING id
        """, (username, title, content, current_time()))

        return True, cursor.fetchone()["id"]


def get_notes(username):
    with connect() as db:
        rows = db.execute("""
            SELECT id, title, content, created
            FROM notes
            WHERE username = %s
            ORDER BY id DESC
        """, (username,)).fetchall()

    return [dict(row) for row in rows]


def delete_note(username, note_id):
    with connect() as db:
        cursor = db.execute("""
            DELETE FROM notes
            WHERE id = %s AND username = %s
        """, (note_id, username))

        return cursor.rowcount > 0


def processor_worker(job):
    action = job.get("action", "")
    content = str(job.get("content", ""))

    if action == "word_count":
        words = content.split()
        return {
            "success": True,
            "words": len(words),
            "characters": len(content),
            "lines": len(content.splitlines())
        }

    if action == "summarize":
        sentences = re.split(r'(?<=[.!?])\s+', content.strip())
        summary = " ".join(sentences[:3])

        return {
            "success": True,
            "summary": summary
        }

    if action == "system":
        return {
            "success": True,
            "cpu_cores": CPU_COUNT,
            "workers": WORKER_COUNT,
            "python": os.sys.version.split()[0],
            "platform": os.name
        }

    return {
        "success": False,
        "error": "Unknown processor job"
    }


def start_processors():
    global EXECUTOR

    if EXECUTOR is None:
        EXECUTOR = ProcessPoolExecutor(
            max_workers=WORKER_COUNT
        )


def run_processor(action, content=""):
    if EXECUTOR is None:
        return processor_worker({
            "action": action,
            "content": content
        })

    try:
        future = EXECUTOR.submit(
            processor_worker,
            {
                "action": action,
                "content": content
            }
        )

        return future.result(timeout=20)

    except Exception:
        return {
            "success": False,
            "error": "Processor temporarily unavailable"
        }


print("draken ai v3.1 processor engine loaded")


# ==========================================
# DRAKEN AI V3.1 - WEBSITE DASHBOARD
# ==========================================

HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>draken ai v3.1</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#090909;color:#eee;font-family:Arial}
button{background:#d92332;color:white;border:0;padding:12px 18px;border-radius:7px;cursor:pointer}
input{width:100%;padding:13px;margin:8px 0;background:#111;color:white;border:1px solid #444;border-radius:7px}
.auth{max-width:420px;margin:70px auto;padding:25px;background:#151515;border:1px solid #333;border-radius:14px}
.logo{text-align:center;color:#f33;font-size:30px;font-weight:bold}
.auth button{width:100%;margin-top:10px}
.hidden{display:none!important}
.layout{display:flex;min-height:100vh}
.sidebar{width:230px;background:#111;padding:20px}
.nav{padding:13px;cursor:pointer;color:#bbb;border-radius:7px}
.nav:hover,.nav.active{background:#301010;color:#f44}
.main{flex:1;padding:25px;min-width:0}
.panel{background:#151515;padding:20px;margin-top:18px;border:1px solid #333;border-radius:12px}
.page{display:none}
.page.active{display:block}
.chat{height:300px;overflow:auto;background:#090909;padding:12px}
.message{padding:12px;margin:8px 0;background:#222;border-radius:8px;overflow-wrap:anywhere}
.user{border-left:3px solid #e33}
.ai{border-left:3px solid #777}
textarea{width:100%;min-height:90px;background:#111;color:white;border:1px solid #444;padding:12px}
@media(max-width:700px){
.layout{display:block}
.sidebar{width:100%}
.navigation{display:flex;overflow:auto}
.nav{white-space:nowrap}
.main{padding:12px}
}
</style>
</head>
<body>

<section id="authScreen" class="auth">
<div class="logo">🐉 draken ai</div>
<h2 id="authTitle">Login to draken ai</h2>

<input id="username" placeholder="Username" autocomplete="username">
<input id="password" type="password" placeholder="Password" autocomplete="current-password">

<button id="authButton" onclick="authenticate()">Login</button>

<p id="authMessage"></p>
<p>
<button onclick="toggleAuth()" style="background:#333">
Create account / Back to login
</button>
</p>
</section>

<div id="application" class="layout hidden">

<aside class="sidebar">
<h2 style="color:#f33">🐉 draken ai</h2>
<p style="color:#aaa">Assistant: drakenjr</p>

<div class="navigation">
<div class="nav active" onclick="showPage('home',this)">Home</div>
<div class="nav" onclick="showPage('chat',this)">AI Chat</div>
<div class="nav" onclick="showPage('agents',this)">AI Agents</div>
<div class="nav" onclick="showPage('creator',this)">Creator Studio</div>
<div class="nav" onclick="showPage('knowledge',this)">Knowledge Center</div>
<div class="nav" onclick="showPage('tools',this)">Smart Tools</div>
<div class="nav" onclick="showPage('projects',this)">Project Manager</div>
<div class="nav" onclick="showPage('account',this)">Account</div>
</div>

<button onclick="logout()" style="margin-top:20px">Logout</button>
</aside>

<main class="main">
<h2 id="pageTitle">Dashboard</h2>
<p id="welcome"></p>

<section id="home" class="page active">
<div class="panel">
<h2>Welcome to draken ai v3.1</h2>
<h3>Meet drakenjr 🐉</h3>
<p>Your workspace for learning, creating and productivity.</p>
</div>
</section>

<section id="chat" class="page">
<div class="panel">
<h2>Chat with drakenjr</h2>
<div id="chatBox" class="chat"></div>
<textarea id="chatInput" placeholder="Message drakenjr..."></textarea>
<button onclick="sendMessage()">Send</button>
</div>
</section>

<section id="agents" class="page">
<div class="panel">
<h2>Multi-Agent System</h2>
<p>Coding · Learning · Writing · Research · Analysis · Project</p>
<p>Agent orchestration is still under development.</p>
</div>
</section>

<section id="creator" class="page">
<div class="panel">
<h2>Creator Studio</h2>
<p>Multi-file project creation will be connected in a later phase.</p>
</div>
</section>

<section id="knowledge" class="page">
<div class="panel">
<h2>Knowledge Center</h2>
<p>Document processing will be connected in a later phase.</p>
</div>
</section>

<section id="tools" class="page">
<div class="panel">
<h2>Calculator</h2>
<input id="calcInput" placeholder="Example: 25 * 4">
<button onclick="calculate()">Calculate</button>
<p id="calcResult"></p>
</div>
<div class="panel">
<h2>Word Counter</h2>
<textarea id="wordInput"></textarea>
<button onclick="countWords()">Count</button>
<p id="wordResult"></p>
</div>
</section>

<section id="projects" class="page">
<div class="panel">
<h2>Project Manager</h2>
<p>Project planning is under development.</p>
</div>
</section>

<section id="account" class="page">
<div class="panel">
<h2>Account</h2>
<p id="accountInfo"></p>
</div>
</section>
</main>
</div>

<script>
let registerMode=false;

function toggleAuth(){
 registerMode=!registerMode;
 document.getElementById('authTitle').textContent=
  registerMode?'Create draken ai account':'Login to draken ai';
 document.getElementById('authButton').textContent=
  registerMode?'Register':'Login';
 document.getElementById('password').value='';
 document.getElementById('authMessage').textContent='';
}

async function authenticate(){
 const username=document.getElementById('username').value.trim();
 const password=document.getElementById('password').value;
 const message=document.getElementById('authMessage');

 if(!username||!password){
  message.textContent='Enter your username and password.';
  return;
 }

 const endpoint=registerMode?'/api/register':'/api/login';

 try{
  const response=await fetch(endpoint,{
   method:'POST',
   credentials:'same-origin',
   headers:{'Content-Type':'application/json'},
   body:JSON.stringify({username,password})
  });

  const data=await response.json();

  if(!response.ok){
   message.textContent=data.error||'Request failed.';
   return;
  }

  if(registerMode){
   message.textContent='Account created! Please log in.';
   toggleAuth();
   return;
  }

  await loadApplication();

 }catch(error){
  message.textContent='Connection error. Please try again.';
 }
}

async function loadApplication(){
 const response=await fetch('/api/me',{credentials:'same-origin'});
 if(!response.ok)return;

 const user=await response.json();

 document.getElementById('authScreen').classList.add('hidden');
 document.getElementById('application').classList.remove('hidden');
 document.getElementById('welcome').textContent=
  'Welcome, '+user.username+' | Role: '+user.role;
 document.getElementById('accountInfo').textContent=
  'Username: '+user.username+' | Role: '+user.role;
}

async function checkLogin(){
 try{
  const response=await fetch('/api/me',{credentials:'same-origin'});
  if(response.ok)await loadApplication();
 }catch(error){}
}

async function logout(){
 await fetch('/api/logout',{
  method:'POST',
  credentials:'same-origin',
  headers:{'Content-Type':'application/json'},
  body:'{}'
 });
 document.getElementById('application').classList.add('hidden');
 document.getElementById('authScreen').classList.remove('hidden');
 document.getElementById('password').value='';
}

function showPage(id,element){
 document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
 document.getElementById(id).classList.add('active');
 document.querySelectorAll('.nav').forEach(n=>n.classList.remove('active'));
 element.classList.add('active');
 document.getElementById('pageTitle').textContent=element.textContent;
}

async function sendMessage(){
 const input=document.getElementById('chatInput');
 const message=input.value.trim();
 if(!message)return;

 addMessage(message,'user');
 input.value='';

 try{
  const response=await fetch('/api/chat',{
   method:'POST',
   credentials:'same-origin',
   headers:{'Content-Type':'application/json'},
   body:JSON.stringify({message})
  });
  const data=await response.json();
  addMessage(data.answer||data.error||'No response','ai');
 }catch(error){
  addMessage('Connection error.','ai');
 }
}

function addMessage(text,type){
 const box=document.getElementById('chatBox');
 const item=document.createElement('div');
 item.className='message '+type;
 item.textContent=text;
 box.appendChild(item);
 box.scrollTop=box.scrollHeight;
}

async function calculate(){
 const expression=document.getElementById('calcInput').value;
 const response=await fetch('/api/calculate',{
  method:'POST',
  credentials:'same-origin',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({expression})
 });
 const data=await response.json();
 document.getElementById('calcResult').textContent=
  data.result||data.error||'Unavailable';
}

async function countWords(){
 const content=document.getElementById('wordInput').value;
 const response=await fetch('/api/word-count',{
  method:'POST',
  credentials:'same-origin',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({content})
 });
 const data=await response.json();
 document.getElementById('wordResult').textContent=
  data.words+' words | '+data.characters+' characters';
}

checkLogin();
</script>
</body>
</html>
"""
HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>draken ai v3.1</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#090909;color:#eee;font-family:Arial}
button{background:#d92332;color:white;border:0;padding:12px 18px;border-radius:7px;cursor:pointer}
input{width:100%;padding:13px;margin:8px 0;background:#111;color:white;border:1px solid #444;border-radius:7px}
.auth{max-width:420px;margin:70px auto;padding:25px;background:#151515;border:1px solid #333;border-radius:14px}
.logo{text-align:center;color:#f33;font-size:30px;font-weight:bold}
.auth button{width:100%;margin-top:10px}
.hidden{display:none!important}
.layout{display:flex;min-height:100vh}
.sidebar{width:230px;background:#111;padding:20px}
.nav{padding:13px;cursor:pointer;color:#bbb;border-radius:7px}
.nav:hover,.nav.active{background:#301010;color:#f44}
.main{flex:1;padding:25px;min-width:0}
.panel{background:#151515;padding:20px;margin-top:18px;border:1px solid #333;border-radius:12px}
.page{display:none}
.page.active{display:block}
.chat{height:300px;overflow:auto;background:#090909;padding:12px}
.message{padding:12px;margin:8px 0;background:#222;border-radius:8px;overflow-wrap:anywhere}
.user{border-left:3px solid #e33}
.ai{border-left:3px solid #777}
textarea{width:100%;min-height:90px;background:#111;color:white;border:1px solid #444;padding:12px}
@media(max-width:700px){
.layout{display:block}
.sidebar{width:100%}
.navigation{display:flex;overflow:auto}
.nav{white-space:nowrap}
.main{padding:12px}
}
</style>
</head>
<body>

<section id="authScreen" class="auth">
<div class="logo">🐉 draken ai</div>
<h2 id="authTitle">Login to draken ai</h2>

<input id="username" placeholder="Username" autocomplete="username">
<input id="password" type="password" placeholder="Password" autocomplete="current-password">

<button id="authButton" onclick="authenticate()">Login</button>

<p id="authMessage"></p>
<p>
<button onclick="toggleAuth()" style="background:#333">
Create account / Back to login
</button>
</p>
</section>

<div id="application" class="layout hidden">

<aside class="sidebar">
<h2 style="color:#f33">🐉 draken ai</h2>
<p style="color:#aaa">Assistant: drakenjr</p>

<div class="navigation">
<div class="nav active" onclick="showPage('home',this)">Home</div>
<div class="nav" onclick="showPage('chat',this)">AI Chat</div>
<div class="nav" onclick="showPage('agents',this)">AI Agents</div>
<div class="nav" onclick="showPage('creator',this)">Creator Studio</div>
<div class="nav" onclick="showPage('knowledge',this)">Knowledge Center</div>
<div class="nav" onclick="showPage('tools',this)">Smart Tools</div>
<div class="nav" onclick="showPage('projects',this)">Project Manager</div>
<div class="nav" onclick="showPage('account',this)">Account</div>
</div>

<button onclick="logout()" style="margin-top:20px">Logout</button>
</aside>

<main class="main">
<h2 id="pageTitle">Dashboard</h2>
<p id="welcome"></p>

<section id="home" class="page active">
<div class="panel">
<h2>Welcome to draken ai v3.1</h2>
<h3>Meet drakenjr 🐉</h3>
<p>Your workspace for learning, creating and productivity.</p>
</div>
</section>

<section id="chat" class="page">
<div class="panel">
<h2>Chat with drakenjr</h2>
<div id="chatBox" class="chat"></div>
<textarea id="chatInput" placeholder="Message drakenjr..."></textarea>
<button onclick="sendMessage()">Send</button>
</div>
</section>

<section id="agents" class="page">
<div class="panel">
<h2>Multi-Agent System</h2>
<p>Coding · Learning · Writing · Research · Analysis · Project</p>
<p>Agent orchestration is still under development.</p>
</div>
</section>

<section id="creator" class="page">
<div class="panel">
<h2>Creator Studio</h2>
<p>Multi-file project creation will be connected in a later phase.</p>
</div>
</section>

<section id="knowledge" class="page">
<div class="panel">
<h2>Knowledge Center</h2>
<p>Document processing will be connected in a later phase.</p>
</div>
</section>

<section id="tools" class="page">
<div class="panel">
<h2>Calculator</h2>
<input id="calcInput" placeholder="Example: 25 * 4">
<button onclick="calculate()">Calculate</button>
<p id="calcResult"></p>
</div>
<div class="panel">
<h2>Word Counter</h2>
<textarea id="wordInput"></textarea>
<button onclick="countWords()">Count</button>
<p id="wordResult"></p>
</div>
</section>

<section id="projects" class="page">
<div class="panel">
<h2>Project Manager</h2>
<p>Project planning is under development.</p>
</div>
</section>

<section id="account" class="page">
<div class="panel">
<h2>Account</h2>
<p id="accountInfo"></p>
</div>
</section>
</main>
</div>

<script>
let registerMode=false;

function toggleAuth(){
 registerMode=!registerMode;
 document.getElementById('authTitle').textContent=
  registerMode?'Create draken ai account':'Login to draken ai';
 document.getElementById('authButton').textContent=
  registerMode?'Register':'Login';
 document.getElementById('password').value='';
 document.getElementById('authMessage').textContent='';
}

async function authenticate(){
 const username=document.getElementById('username').value.trim();
 const password=document.getElementById('password').value;
 const message=document.getElementById('authMessage');

 if(!username||!password){
  message.textContent='Enter your username and password.';
  return;
 }

 const endpoint=registerMode?'/api/register':'/api/login';

 try{
  const response=await fetch(endpoint,{
   method:'POST',
   credentials:'same-origin',
   headers:{'Content-Type':'application/json'},
   body:JSON.stringify({username,password})
  });

  const data=await response.json();

  if(!response.ok){
   message.textContent=data.error||'Request failed.';
   return;
  }

  if(registerMode){
   message.textContent='Account created! Please log in.';
   toggleAuth();
   return;
  }

  await loadApplication();

 }catch(error){
  message.textContent='Connection error. Please try again.';
 }
}

async function loadApplication(){
 const response=await fetch('/api/me',{credentials:'same-origin'});
 if(!response.ok)return;

 const user=await response.json();

 document.getElementById('authScreen').classList.add('hidden');
 document.getElementById('application').classList.remove('hidden');
 document.getElementById('welcome').textContent=
  'Welcome, '+user.username+' | Role: '+user.role;
 document.getElementById('accountInfo').textContent=
  'Username: '+user.username+' | Role: '+user.role;
}

async function checkLogin(){
 try{
  const response=await fetch('/api/me',{credentials:'same-origin'});
  if(response.ok)await loadApplication();
 }catch(error){}
}

async function logout(){
 await fetch('/api/logout',{
  method:'POST',
  credentials:'same-origin',
  headers:{'Content-Type':'application/json'},
  body:'{}'
 });
 document.getElementById('application').classList.add('hidden');
 document.getElementById('authScreen').classList.remove('hidden');
 document.getElementById('password').value='';
}

function showPage(id,element){
 document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
 document.getElementById(id).classList.add('active');
 document.querySelectorAll('.nav').forEach(n=>n.classList.remove('active'));
 element.classList.add('active');
 document.getElementById('pageTitle').textContent=element.textContent;
}

async function sendMessage(){
 const input=document.getElementById('chatInput');
 const message=input.value.trim();
 if(!message)return;

 addMessage(message,'user');
 input.value='';

 try{
  const response=await fetch('/api/chat',{
   method:'POST',
   credentials:'same-origin',
   headers:{'Content-Type':'application/json'},
   body:JSON.stringify({message})
  });
  const data=await response.json();
  addMessage(data.answer||data.error||'No response','ai');
 }catch(error){
  addMessage('Connection error.','ai');
 }
}

function addMessage(text,type){
 const box=document.getElementById('chatBox');
 const item=document.createElement('div');
 item.className='message '+type;
 item.textContent=text;
 box.appendChild(item);
 box.scrollTop=box.scrollHeight;
}

async function calculate(){
 const expression=document.getElementById('calcInput').value;
 const response=await fetch('/api/calculate',{
  method:'POST',
  credentials:'same-origin',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({expression})
 });
 const data=await response.json();
 document.getElementById('calcResult').textContent=
  data.result||data.error||'Unavailable';
}

async function countWords(){
 const content=document.getElementById('wordInput').value;
 const response=await fetch('/api/word-count',{
  method:'POST',
  credentials:'same-origin',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({content})
 });
 const data=await response.json();
 document.getElementById('wordResult').textContent=
  data.words+' words | '+data.characters+' characters';
}

checkLogin();
</script>
</body>
</html>
"""

print("draken ai v3.1 dashboard loaded")


# ==========================================
# DRAKEN AI V3.1 - BACKEND API
# ==========================================

class DrakenHandler(BaseHTTPRequestHandler):

    def send_json(self, data, status=200, cookie=None):
        body = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8"
        )
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")

        if cookie:
            self.send_header("Set-Cookie", cookie)

        self.end_headers()
        self.wfile.write(body)

    def send_html(self):
        body = HTML.encode("utf-8")

        self.send_response(200)
        self.send_header(
            "Content-Type",
            "text/html; charset=utf-8"
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))

            if length < 0 or length > 100000:
                return None

            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def get_token(self):
        cookie = SimpleCookie()

        try:
            cookie.load(self.headers.get("Cookie", ""))
            return cookie["draken_session"].value
        except (KeyError, Exception):
            return None

    def get_current_session(self):
        return get_session(self.get_token())

    def get_user(self):
        return self.get_current_session()

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/":
            self.send_html()
            return

        session = self.get_current_session()

        if path.startswith("/api/") and not session:
            self.send_json(
                {"error": "Please log in first."},
                401
            )
            return

        if path == "/api/me":
            self.send_json({
                "username": session["username"],
                "role": session["role"],
                "app": APP_NAME,
                "version": VERSION
            })
            return

        if path == "/api/history":
            self.send_json({
                "history": get_history(session["username"])
            })
            return

        if path == "/api/tasks":
            self.send_json({
                "tasks": get_tasks(session["username"])
            })
            return

        if path == "/api/notes":
            self.send_json({
                "notes": get_notes(session["username"])
            })
            return

        if path == "/api/system":
            if not require_boss(session):
                self.send_json({"error": "BOSS permission required."}, 403)
                return

            self.send_json(run_processor("system"))
            return

        self.send_json({"error": "API route not found."}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        data = self.read_json()

        if data is None or not isinstance(data, dict):
            self.send_json({"error": "Invalid request data."}, 400)
            return

        if path == "/api/register":
            username = str(data.get("username", ""))
            password = str(data.get("password", ""))

            success, result = create_user(username, password)

            if not success:
                self.send_json({"error": result}, 400)
                return

            self.send_json({
                "success": True,
                "role": result,
                "message": "Account created. Please log in."
            })
            return

        if path == "/api/login":
            username = str(data.get("username", ""))
            password = str(data.get("password", ""))

            success, result = login_user(username, password)

            if not success:
                self.send_json({"error": result}, 401)
                return

            secure = "; Secure" if (
                self.headers.get("X-Forwarded-Proto", "").lower() == "https"
            ) else ""

            cookie = (
                f"draken_session={result}; Path=/; "
                f"HttpOnly; SameSite=Lax; Max-Age={SESSION_LIFETIME}"
                + secure
            )

            self.send_json(
                {"success": True, "message": "Login successful."},
                cookie=cookie
            )
            return

        if path == "/api/logout":
            logout_user(self.get_token())

            self.send_json(
                {"success": True},
                cookie="draken_session=; Path=/; HttpOnly; "
                       "SameSite=Lax; Max-Age=0"
            )
            return

        session = self.get_current_session()

        if not session:
            self.send_json({"error": "Please log in first."}, 401)
            return

        username = session["username"]

        if path == "/api/chat":
            message = str(data.get("message", ""))[:10000]
            answer = drakenjr_reply(message, username)

            save_history(username, message, answer)

            self.send_json({"answer": answer})
            return

        if path == "/api/calculate":
            expression = str(data.get("expression", ""))[:500]

            self.send_json({
                "result": safe_calculate(expression)
            })
            return

        if path == "/api/word-count":
            content = str(data.get("content", ""))[:50000]

            result = run_processor("word_count", content)
            self.send_json(result)
            return

        if path == "/api/summarize":
            content = str(data.get("content", ""))[:50000]

            result = run_processor("summarize", content)
            self.send_json(result)
            return

        if path == "/api/task/add":
            success, result = add_task(
                username,
                str(data.get("task", ""))
            )

            self.send_json({
                "success": success,
                "result": result
            }, 200 if success else 400)
            return

        if path == "/api/task/complete":
            success = complete_task(
                username,
                int(data.get("id", 0))
            )

            self.send_json({"success": success})
            return

        if path == "/api/task/delete":
            success = delete_task(
                username,
                int(data.get("id", 0))
            )

            self.send_json({"success": success})
            return

        if path == "/api/note/add":
            success, result = add_note(
                username,
                str(data.get("title", "")),
                str(data.get("content", ""))
            )

            self.send_json({
                "success": success,
                "result": result
            }, 200 if success else 400)
            return

        if path == "/api/note/delete":
            success = delete_note(
                username,
                int(data.get("id", 0))
            )

            self.send_json({"success": success})
            return

        if path == "/api/history/clear":
            clear_history(username)
            self.send_json({"success": True})
            return

        self.send_json({"error": "API route not found."}, 404)

    def log_message(self, format, *args):
        print(
            "[draken ai]",
            self.address_string(),
            format % args
        )


print("draken ai v3.1 backend API loaded")


# ==========================================
# DRAKEN AI V3.1 - STARTUP ENGINE
# ==========================================

def main():
    global EXECUTOR

    multiprocessing.freeze_support()

    setup_database()
    start_processors()

    print("\n" + "=" * 45)
    print("          draken ai v3.1")
    print("          Assistant: drakenjr")
    print("=" * 45)
    print("Local address: http://127.0.0.1:8010")
    print("CPU cores:", CPU_COUNT)
    print("Workers:", WORKER_COUNT)
    print("Database:", DB_FILE)
    print("Press CTRL+C to stop.")
    print("=" * 45)

    server = ThreadingHTTPServer(
        (HOST, PORT),
        DrakenHandler
    )

    try:
        server.serve_forever()

    except KeyboardInterrupt:
        print("\ndrakenjr shutting down...")

    finally:
        server.server_close()

        if EXECUTOR is not None:
            EXECUTOR.shutdown(
                wait=False,
                cancel_futures=True
            )


if __name__ == "__main__":
    main()

