import base64, os, re, sys, time, random, sqlite3, hashlib, secrets, ipaddress
from datetime import datetime, timedelta
from flask import Flask, request, session, redirect, abort, g, flash, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

DB = "educrm.db"
# Demo mode is only for the hosted review link (made-up data). Off by default.
DEMO = os.getenv("DEMO_MODE") == "1"
NETS = [ipaddress.ip_network(n) for n in os.getenv("OFFICE_NETS", "127.0.0.0/8,192.168.0.0/16").split(",")]
GATEWAY_KEY = os.getenv("GATEWAY_KEY") or secrets.token_hex(16)
CHANNELS = ["call", "whatsapp", "sms", "email", "webchat", "video", "walkin"]
STAGES = ["New", "Contacted", "Counselled", "Applied", "Enrolled", "Lost"]
FAILS, VIEWS = {}, {}
# The only script in the app: show or hide the password. The browser runs it because its hash is in the CSP.
EYE_JS = "var p=document.getElementById('pw'),b=document.getElementById('eye');b.onclick=function(){var s=p.type==='password';p.type=s?'text':'password';b.setAttribute('aria-label',s?'Hide password':'Show password');b.classList.toggle('on',s)};"
EYE_HASH = base64.b64encode(hashlib.sha256(EYE_JS.encode()).digest()).decode()

app = Flask(__name__)
app.secret_key = secrets.token_bytes(32)
app.permanent_session_lifetime = timedelta(minutes=15)
app.config.update(SESSION_COOKIE_SECURE=DEMO, SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=20000)

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    d = g.pop("db", None)
    if d:
        d.commit()
        d.close()

def q(sql, *a): return db().execute(sql, a)
def now(): return datetime.now().isoformat(sep=" ", timespec="seconds")
def sha(x): return hashlib.sha256(x.encode()).hexdigest()

def log(action):
    last = q("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev = last[0] if last else ""
    row = (now(), session.get("name", "-"), action)
    q("INSERT INTO audit(at,who,action,prev,hash) VALUES(?,?,?,?,?)", *row, prev, sha("|".join((prev, *row))))

@app.before_request
def guard():
    if request.path in ("/enquiry", "/inbound"):   # write-only, show no student data
        return
    ip = ipaddress.ip_address(request.remote_addr)
    if not DEMO and not any(ip in n for n in NETS):
        log(f"blocked: outside office network {ip}")
        abort(403)
    if request.method == "POST" and not secrets.compare_digest(
            request.form.get("csrf", "").encode(), session.get("csrf", "x").encode()):
        abort(400)
    if request.path.startswith("/enroll/") or (DEMO and request.path == "/demo-register"):
        return
    if not q("SELECT 1 FROM devices WHERE token=?", sha(request.cookies.get("device", ""))).fetchone():
        log("blocked: unregistered device")
        abort(403)
    if request.path != "/login" and "uid" not in session:
        return redirect("/login")

@app.after_request
def headers(r):
    r.headers["Cache-Control"] = "no-store"
    r.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-" + EYE_HASH + "'; form-action 'self'; frame-ancestors 'none'"
    return r

BASE = """<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>EduCRM</title>
<style>
:root{--ink:#1c1a3f;--indigo:#3d348b;--sun:#ffb627;--bg:#f5f3fc;--line:#e2ddf1}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 "Avenir Next","Segoe UI",sans-serif;background:var(--bg);color:var(--ink)}
header{background:var(--ink);color:#fff;padding:14px 28px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;border-bottom:5px solid var(--sun)}
header b{font-size:1.4rem;margin-right:20px}header a{color:#fff;text-decoration:none;padding:6px 14px;border-radius:99px}header a:hover{background:#fff2}header .me{margin-left:auto;background:#fff2;padding:6px 14px;border-radius:99px}
main{max-width:1140px;margin:auto;padding:28px}h1{font-size:2rem;line-height:1.2;margin:0 0 6px}h2{font-size:1.15rem;margin:0 0 14px}a{color:var(--indigo);font-weight:600}
.card{background:#fff;border-radius:16px;padding:22px;margin-bottom:18px;box-shadow:0 10px 28px #3d348b17}.narrow{max-width:460px;margin:32px auto}
label{display:block;font-weight:600;font-size:.85rem;margin-bottom:12px}input,select{display:block;width:100%;font:inherit;padding:10px 12px;margin-top:4px;border:2px solid var(--line);border-radius:10px;background:#fff}
input[type=checkbox]{display:inline;width:auto;margin-right:6px}button{font:inherit;font-weight:700;background:var(--indigo);color:#fff;border:0;border-radius:10px;padding:11px 22px;cursor:pointer}:focus-visible{outline:3px solid var(--sun);outline-offset:2px}
.New{--c:#2f62d9}.Contacted{--c:#0b7a7c}.Counselled{--c:#7d42c4}.Applied{--c:#a85d00}.Enrolled{--c:#177d43}.Lost{--c:#b83a35}
.call{--c:#2f62d9}.whatsapp{--c:#177d43}.sms{--c:#a85d00}.email{--c:#b83a35}.webchat{--c:#0b7a7c}.video{--c:#7d42c4}.walkin{--c:#3d348b}
.pipe{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin:20px 0 12px}.pipe a{background:var(--c);color:#fff;border-radius:14px;padding:14px;text-decoration:none}.pipe b{display:block;font-size:2.3rem;line-height:1.1}.pipe a.on{outline:4px solid var(--sun)}
.bar{display:flex;gap:2px;height:12px;border-radius:99px;overflow:hidden;margin-bottom:22px}.bar i{background:var(--c)}
.pill{background:var(--c,var(--indigo));color:#fff;border-radius:99px;padding:3px 12px;font-size:.8rem;font-weight:600}
.av{display:inline-grid;place-items:center;width:36px;height:36px;border-radius:50%;background:var(--c);color:#fff;font-weight:700;margin-right:10px}.hero{display:flex;align-items:center;gap:8px;margin-bottom:18px}.hero .av{width:68px;height:68px;font-size:1.6rem}
.wrap{overflow-x:auto}table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid var(--line);text-align:left}tr:hover td{background:var(--bg)}
.search{display:flex;gap:10px;align-items:center;margin-bottom:12px}.search input{margin:0;max-width:300px}
.cols{display:grid;grid-template-columns:1fr 1.6fr;gap:18px;align-items:start}.tl{list-style:none;padding:0;margin:0}.tl li{border-left:5px solid var(--c);background:var(--bg);border-radius:0 12px 12px 0;padding:10px 14px;margin-bottom:12px}.tl small{display:block;margin-bottom:4px}
.split{display:grid;grid-template-columns:1.2fr 1fr;max-width:940px;margin:5vh auto;background:#fff;border-radius:22px;overflow:hidden;box-shadow:0 24px 60px #3d348b33}.split>div{padding:42px}.promise{background:linear-gradient(150deg,var(--ink),var(--indigo));color:#fff}.promise h1{font-size:2.5rem}.promise span{display:block;margin-top:18px;border-left:5px solid var(--sun);padding-left:14px}
.ok{color:#177d43;font-weight:700;margin:0 0 4px}
.flash{background:#fff3d6;border-left:5px solid var(--sun);padding:12px 16px;border-radius:8px}.bad td{color:#b83a35;font-weight:600}
@media(max-width:760px){.pipe{grid-template-columns:repeat(3,1fr)}.cols,.split{grid-template-columns:1fr}main{padding:14px}}
.brand{display:block;color:var(--sun);font-size:1.3rem;margin-bottom:32px}.badges{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 30px}.badges span{background:#e3f6ea;color:#12663a;border-radius:99px;padding:5px 14px;font-weight:700;font-size:.85rem}.split button{width:100%}
@media(min-width:601px){.split{grid-template-columns:1.2fr 1fr}.split>div{padding:34px}}.split .promise h1{font-size:clamp(1.6rem,3.6vw,2.5rem)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-top:18px}.stats div{background:#fff;border-radius:14px;padding:14px 18px;border-left:6px solid var(--sun);box-shadow:0 8px 22px #3d348b14}.stats b{display:block;font-size:1.9rem}
.steps{display:flex;gap:5px;list-style:none;padding:0;margin:0 0 20px}.steps li{flex:1;text-align:center;padding:9px 3px;border-radius:8px;background:#e6e2f5;font-weight:700;font-size:.8rem}.steps li.done{background:var(--indigo);color:#fff}.steps li.now{background:var(--sun)}
th{font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;color:#5d5a80}
.split{min-height:520px;margin:max(0px,calc(50vh - 290px)) auto 0}.split>div{display:flex;flex-direction:column;justify-content:center}
.err{background:#fde8e7;color:#9b1c1c;border-left:5px solid #c0392b;border-radius:8px;padding:10px 14px;font-weight:700}
.pw{position:relative;margin-bottom:12px}.pw input{padding-right:52px}.split .pw button{position:absolute;right:6px;top:8px;width:auto;background:none;color:var(--indigo);padding:6px 8px}.eye line{display:none}.eye.on line{display:inline}
</style>
{% if request.path!='/login' %}<header><b>EduCRM</b>{% if session.uid %}<a href=/>Students</a><a href=/enquiry>Add walk-in</a>{% if session.role=='manager' %}<a href=/audit>Audit log</a>{% endif %}
<span class=me>{{session.name|title}}, {{'team lead' if session.role=='lead' else session.role}}</span><a href=/logout>Log out</a>{% endif %}</header>{% endif %}
<main>{% for m in get_flashed_messages() %}<p class=flash role=status>{{m}}</p>{% endfor %}"""
CSRF = '<input type=hidden name=csrf value="{{session.csrf}}">'

def page(body, **c):
    session.setdefault("csrf", secrets.token_hex(16))
    return render_template_string(BASE + body + "</main>", **c)

@app.errorhandler(403)
def blocked(_):
    return page("<div class='card narrow'><h1>Access blocked</h1><p>Use a registered office computer on the office network, or ask your manager. This attempt may be recorded.</p>{% if demo and not session.uid %}<p><b>Reviewing this entry?</b> Every new browser is blocked first. In the real office, a manager registers each computer.</p><form method=post action=/demo-register>" + CSRF + "<button>Register this browser for the demo</button></form>{% endif %}</div>", demo=DEMO), 403

@app.errorhandler(429)
def limited(_):
    return page("<div class='card narrow'><h1>View limit reached</h1><p>You can open 30 student pages in 10 minutes. Try again shortly.</p></div>"), 429

@app.template_global()
def label(c):
    return {"walkin": "Walk-in", "webchat": "Web chat", "whatsapp": "WhatsApp", "sms": "SMS"}.get(c, c.title())

def mask(p): return p[:2] + "XXXXXX" + p[-2:]
def clean(t):
    t = re.sub(r"\S+@\S+", "[email hidden]", t)
    return re.sub(r"\+?\d[\d\s\-().]{7,}\d", "[number hidden]", t)

def gateway(sid, channel, direction, text):
    """The one door for every channel. Real provider adapters plug in here; the demo only records."""
    if channel not in CHANNELS or direction not in ("in", "out"):
        abort(400)
    q("INSERT INTO events(student,channel,direction,text,at) VALUES(?,?,?,?,?)", sid, channel, direction, text[:500], now())

def add_lead(name, phone, course, source):
    s = q("SELECT id FROM students WHERE phone=?", phone).fetchone()
    if s:
        sid = s["id"]
    else:   # give it to the counsellor with the fewest open students
        owner = q("""SELECT u.id FROM users u LEFT JOIN students s ON s.owner=u.id AND s.stage NOT IN ('Enrolled','Lost')
                     WHERE u.role='counsellor' GROUP BY u.id ORDER BY COUNT(s.id), u.id""").fetchone()[0]
        sid = q("INSERT INTO students(name,phone,course,source,stage,owner) VALUES(?,?,?,?,'New',?)",
                name, phone, course, source, owner).lastrowid
    gateway(sid, source, "in", f"Enquiry about {course}")

def scope():
    if session["role"] == "manager": return "1=1", ()
    if session["role"] == "lead": return "u.team=?", (session["team"],)
    return "s.owner=?", (session["uid"],)

def student(sid):
    where, a = scope()
    s = q(f"SELECT s.* FROM students s JOIN users u ON u.id=s.owner WHERE s.id=? AND {where}", sid, *a).fetchone()
    if not s:
        log(f"denied: student {sid}")
        abort(403)
    return s

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET" and "uid" in session:
        return redirect("/")
    msg = ""
    if request.method == "POST":
        name = request.form["name"][:30]
        recent = [t for t in FAILS.get(name, []) if time.time() - t < 300]
        u = q("SELECT * FROM users WHERE name=?", name).fetchone()
        if len(recent) < 5 and u and check_password_hash(u["pw"], request.form["password"]):
            session.clear()
            session.permanent = True
            session.update(uid=u["id"], name=u["name"], role=u["role"], team=u["team"])
            log("login")
            return redirect("/")
        FAILS[name] = recent + [time.time()]
        log(f"failed login: {name}")
        msg = "Login failed. After 5 tries, wait 5 minutes."
    return page("<div class=split><div class=promise><b class=brand>EduCRM</b><h1>Every conversation.<br>One timeline.</h1><span>Student records open only on registered office computers.</span></div>"
        "<div><h2>Staff log in</h2>{% if demo %}<p>Demo accounts: <b>meera</b> (manager), <b>ravi</b> (team lead), <b>priya</b> (counsellor). Password: <b>demo-only-123</b>. Use made-up details only.</p>{% endif %}{% if msg %}<p class=err role=alert>{{msg}}</p>{% endif %}<form method=post>" + CSRF +
        "<label>Username<input name=name required autofocus></label><label for=pw>Password</label><div class=pw><input id=pw name=password type=password required><button type=button id=eye class=eye aria-label='Show password'><svg viewBox='0 0 24 24' width=22 height=22 fill=none stroke=currentColor stroke-width=2><path d='M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z'/><circle cx=12 cy=12 r=3 /><line x1=4 y1=20 x2=20 y2=4 /></svg></button></div><button>Log in</button></form></div></div><script>" + EYE_JS + "</script>", msg=msg, demo=DEMO)

@app.get("/logout")
def logout():
    session.clear()
    return redirect("/login")

@app.get("/enroll/<code>")
def enroll(code):
    d = q("SELECT id FROM devices WHERE code=?", sha(code)).fetchone()
    if not d:
        abort(403)
    token = secrets.token_urlsafe(32)
    q("UPDATE devices SET token=?, code=NULL WHERE id=?", sha(token), d["id"])
    log(f"device {d['id']} registered")
    r = redirect("/login")
    r.set_cookie("device", token, httponly=True, samesite="Strict", max_age=86400 * 90)
    return r

@app.post("/demo-register")
def demo_register():
    if not DEMO:
        abort(404)
    token = secrets.token_urlsafe(32)
    q("INSERT INTO devices(token) VALUES(?)", sha(token))
    log("demo browser registered")
    r = redirect("/login")
    r.set_cookie("device", token, httponly=True, secure=True, samesite="Strict", max_age=86400)
    return r

@app.get("/")
def home():
    where, a = scope()
    base = "FROM students s JOIN users u ON u.id=s.owner WHERE " + where
    counts = dict(q("SELECT stage, COUNT(*) " + base + " GROUP BY stage", *a).fetchall())
    term, stage = request.args.get("q", ""), request.args.get("stage", "")
    rows = q("SELECT s.*, u.name counsellor " + base + " AND s.name LIKE ? AND (?='' OR s.stage=?) ORDER BY s.id DESC LIMIT 20",
             *a, f"%{term}%", stage, stage).fetchall()
    log("list view: students " + ",".join(str(r["id"]) for r in rows))
    return page("""<h1>Admissions pipeline</h1><p>Choose a stage to filter the list.</p>
{% set total = counts.values()|sum %}<div class=stats><div><b>{{total}}</b>Students in your view</div><div><b>{{counts.get('Contacted',0)+counts.get('Counselled',0)+counts.get('Applied',0)}}</b>In progress</div>{% if session.role=='manager' %}<div><b>{{blocked}}</b>Blocked access attempts</div>{% endif %}<div><b>{{(100*counts.get('Enrolled',0)/total)|round|int if total else 0}}%</b>Conversion rate</div></div>
<nav class=pipe>{% for x in stages %}<a href="/?stage={{x}}" class="{{x}} {{'on' if x==stage}}"><b>{{counts.get(x,0)}}</b>{{x}}</a>{% endfor %}</nav>
<div class=bar aria-hidden=true>{% for x in stages %}<i class={{x}} style="flex:{{counts.get(x,0)}}"></i>{% endfor %}</div>
<div class=card><form class=search><input name=q value="{{term}}" placeholder="Search by name" aria-label="Search by name"><button>Search</button><a href=/>Show all</a></form>
<p><b>Showing {{rows|length}} {{stage}} student{{'s' if rows|length!=1}}{{' (20 at most)' if rows|length==20}}</b></p>
<div class=wrap><table><tr><th>Student<th>Phone<th>Course<th>Source<th>Stage<th>Counsellor</tr>{% for s in rows %}
<tr><td><span class="av {{s.stage}}">{{s.name[:1]|upper}}</span><a href=/student/{{s.id}}>{{s.name}}</a><td>{{mask(s.phone)}}<td>{{s.course}}<td><span class="pill {{s.source}}">{{label(s.source)}}</span><td><span class="pill {{s.stage}}">{{s.stage}}</span><td>{{s.counsellor|title}}</tr>
{% else %}<tr><td colspan=6>No students match. Choose Show all.</tr>{% endfor %}</table></div></div>""",
        counts=counts, rows=rows, mask=mask, stages=STAGES, stage=stage, term=term,
        blocked=q("SELECT COUNT(*) FROM audit WHERE action LIKE 'blocked%'").fetchone()[0])

@app.get("/student/<int:sid>")
def view(sid):
    s = student(sid)
    seen = [t for t in VIEWS.get(session["uid"], []) if time.time() - t < 600]
    if len(seen) >= 30:
        log("blocked: view limit")
        abort(429)
    VIEWS[session["uid"]] = seen + [time.time()]
    log(f"viewed student {sid}")
    events = q("SELECT * FROM events WHERE student=? ORDER BY id DESC", sid).fetchall()
    team = []
    if session["role"] != "counsellor":
        team = q("SELECT * FROM users WHERE role='counsellor' AND (?='manager' OR team=?)", session["role"], session["team"]).fetchall()
    return page("<div class=hero><span class='av {{s.stage}}'>{{s.name[:1]|upper}}</span><div><h1>{{s.name}}</h1>{{mask(s.phone)}} &nbsp; {{s.course}} &nbsp; <span class='pill {{s.stage}}'>{{s.stage}}</span></div></div><ol class=steps>{% for x in stages[:5] %}<li class='{{'now' if x==s.stage else ('done' if s.stage!='Lost' and loop.index0 < stages.index(s.stage))}}'>{{x}}</li>{% endfor %}</ol><div class=cols><div>"
        "<form class=card method=post action=/student/{{s.id}}/send><h2>Contact student</h2>" + CSRF +
        "<label>Channel<select name=channel>{% for c in channels %}<option value={{c}}>{{label(c)}}</option>{% endfor %}</select></label>"
        "<label>Type<select name=direction><option value=out>Send or call</option><option value=in>Simulate a reply</option></select></label>"
        "<label>Message or call note<input name=text required maxlength=500></label><button>Add to timeline</button></form>"
        "<form class=card method=post action=/student/{{s.id}}/stage>" + CSRF +
        "<label>Stage<select name=stage>{% for x in stages %}<option {{'selected' if x==s.stage}}>{{x}}</option>{% endfor %}</select></label><button>Save stage</button></form>"
        "{% if team %}<form class=card method=post action=/student/{{s.id}}/assign>" + CSRF +
        "<label>Counsellor<select name=owner>{% for u in team %}<option value={{u.id}} {{'selected' if u.id==s.owner}}>{{u.name|title}}</option>{% endfor %}</select></label><button>Assign</button></form>{% endif %}"
        "</div><section class=card><h2>Timeline</h2><p>{{events|length}} entries on {% for c in events|map(attribute='channel')|unique %}<span class='pill {{c}}'>{{label(c)}}</span> {% endfor %}</p><ul class=tl>{% for e in events %}<li class='{{e.channel}}'><small><span class=pill>{{label(e.channel)}}</span> {{'received' if e.direction=='in' else 'sent'}}, {{e.at}}</small>{{clean(e.text)}}</li>{% endfor %}</ul></section></div>",
        s=s, events=events, team=team, channels=CHANNELS, stages=STAGES, mask=mask, clean=clean)

@app.post("/student/<int:sid>/<action>")
def change(sid, action):
    student(sid)
    f = request.form
    if action == "send":
        gateway(sid, f["channel"], f["direction"], f["text"])
    elif action == "stage" and f["stage"] in STAGES:
        q("UPDATE students SET stage=? WHERE id=?", f["stage"], sid)
    elif action == "assign" and session["role"] != "counsellor":
        u = q("SELECT * FROM users WHERE id=? AND role='counsellor'", f["owner"]).fetchone()
        if not u or (session["role"] == "lead" and u["team"] != session["team"]):
            abort(403)
        q("UPDATE students SET owner=? WHERE id=?", u["id"], sid)
    else:
        abort(400)
    log(f"{action}: student {sid}")
    flash("Saved.")
    return redirect(f"/student/{sid}")

@app.route("/enquiry", methods=["GET", "POST"])
def enquiry():
    msg = ""
    if request.method == "POST":
        f = request.form
        name, phone, course = f.get("name", "").strip()[:60], f.get("phone", ""), f.get("course", "").strip()[:60]
        if name and course and re.fullmatch(r"\d{10}", phone) and f.get("consent") and f.get("source") in ("webchat", "walkin"):
            add_lead(name, phone, course, f["source"])
            msg = "Thank you. A counsellor will contact you."
        else:
            msg = "Fill every field, use a 10-digit number and tick consent."
    return page("""<div class='card narrow'><h1>Admission enquiry</h1><p role=status>{{msg}}</p><form method=post>
<label>Name<input name=name required></label><label>Mobile number (10 digits)<input name=phone inputmode=numeric pattern="[0-9]{10}" required></label>
<label>Course<input name=course required></label><label>Source<select name=source><option value=webchat>Online</option><option value=walkin {{'selected' if session.uid}}>Walk-in</option></select></label>
<label><input type=checkbox name=consent required>I agree to be contacted about admission.</label><button>Send enquiry</button></form></div>""", msg=msg)

@app.post("/inbound")
def inbound():
    """Webhook for channel providers: write-only and protected by a secret key."""
    if not secrets.compare_digest(request.headers.get("X-Gateway-Key", "").encode(), GATEWAY_KEY.encode()):
        abort(403)
    d = request.get_json(silent=True) or {}
    s = q("SELECT id FROM students WHERE phone=?", str(d.get("phone", ""))).fetchone()
    if s:
        gateway(s["id"], d.get("channel"), "in", str(d.get("text", "")))
    return "", 204

@app.get("/audit")
def audit():
    if session["role"] != "manager":
        abort(403)
    prev, intact = "", True
    for r in q("SELECT * FROM audit ORDER BY id"):
        intact = intact and r["prev"] == prev and r["hash"] == sha("|".join((prev, r["at"], r["who"], r["action"])))
        prev = r["hash"]
    rows = q("SELECT * FROM audit ORDER BY id DESC LIMIT 100").fetchall()
    return page("""<h1>Audit log</h1><p>Latest 100 entries. Chain check: <span class=pill>{{'intact' if intact else 'BROKEN'}}</span></p>
<div class="card wrap"><table><tr><th>Time<th>Who<th>What happened</tr>{% for r in rows %}
<tr class="{{'bad' if r.action.startswith(('blocked','denied','failed'))}}"><td>{{r.at}}<td>{{r.who}}<td>{{r.action}}</tr>{% endfor %}</table></div>""", rows=rows, intact=intact)

def seed():
    db().executescript("""
    DROP TABLE IF EXISTS users; DROP TABLE IF EXISTS devices; DROP TABLE IF EXISTS students;
    DROP TABLE IF EXISTS events; DROP TABLE IF EXISTS audit;
    CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT UNIQUE, pw TEXT, role TEXT, team TEXT);
    CREATE TABLE devices(id INTEGER PRIMARY KEY, code TEXT, token TEXT);
    CREATE TABLE students(id INTEGER PRIMARY KEY, name TEXT, phone TEXT UNIQUE, course TEXT, source TEXT, stage TEXT, owner INTEGER);
    CREATE TABLE events(id INTEGER PRIMARY KEY, student INTEGER, channel TEXT, direction TEXT, text TEXT, at TEXT);
    CREATE TABLE audit(id INTEGER PRIMARY KEY, at TEXT, who TEXT, action TEXT, prev TEXT, hash TEXT);""")
    for name, role, team in [("meera", "manager", None), ("ravi", "lead", "A"), ("priya", "counsellor", "A"),
                             ("arjun", "counsellor", "A"), ("sana", "counsellor", "B")]:
        q("INSERT INTO users(name,pw,role,team) VALUES(?,?,?,?)", name, generate_password_hash("demo-only-123", method="pbkdf2:sha256"), role, team)
    for i in range(30):   # synthetic students only
        add_lead(f"{'Aarav Diya Kabir Ananya Rohan Isha Vivaan Meher Arnav Sara'.split()[i % 10]} {'Sharma Verma Iyer Khan Das Nair Singh'.split()[i % 7]}", f"90000{i:05d}", random.choice(["BBA", "BCA", "BCom"]), random.choice(["webchat", "walkin"]))
        q("UPDATE students SET stage=? WHERE phone=?", random.choice(STAGES), f"90000{i:05d}")

if DEMO:   # a fresh host has no database, so create the made-up data
    with app.app_context():
        if not q("SELECT 1 FROM sqlite_master WHERE name='users'").fetchone():
            seed()

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    with app.app_context():
        if cmd == "seed":
            seed()
            print("Sample data created.")
        elif cmd == "device":
            code = secrets.token_urlsafe(12)
            q("INSERT INTO devices(code) VALUES(?)", sha(code))
            print(f"Open once on that computer: http://127.0.0.1:5001/enroll/{code}")
    if cmd == "run":
        print("Gateway key:", GATEWAY_KEY)
        app.run(host=os.getenv("HOST", "127.0.0.1"), port=5001)
