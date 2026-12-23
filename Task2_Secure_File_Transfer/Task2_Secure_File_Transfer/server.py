"""Secure file server: stores only ciphertext, writes JSON audit logs and SOC alerts."""
import base64, datetime, ipaddress, json, os, re, sqlite3, time, uuid
from collections import defaultdict, deque
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash

os.makedirs("data", exist_ok=True)
os.makedirs("logs", exist_ok=True)
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
events = defaultdict(deque)

def db():
    c = sqlite3.connect("data/app.db")
    c.execute("CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, pw TEXT, pub TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, sender TEXT, recipient TEXT, name TEXT)")
    return c

def write(path, **data):
    data = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(), **data}
    with open(path, "a") as f:
        f.write(json.dumps(data) + "\n")

def audit(action, result, user=None, **extra):
    write("logs/audit.log", action=action, result=result,
          user=user or g.get("user"), ip=request.remote_addr, **extra)

def count(key, window):
    q, now = events[key], time.time()
    q.append(now)
    while q and now - q[0] > window:
        q.popleft()
    return len(q)

def alert(rule, severity, user):
    write("logs/alerts.log", rule=rule, severity=severity, user=user, ip=request.remote_addr)

def error(msg, code):
    return jsonify(error=msg), code

def authenticate():
    a = request.authorization
    if not a or not a.username:
        return error("login required", 401)
    key = ("fail", a.username, request.remote_addr)
    recent = [t for t in events[key] if time.time() - t < 300]
    if len(recent) >= 5:
        audit("login", "blocked", a.username)
        return error("too many attempts, wait 5 minutes", 429)
    row = db().execute("SELECT pw FROM users WHERE name=?", (a.username,)).fetchone()
    if not row or not check_password_hash(row[0], a.password or ""):
        audit("login", "fail", a.username)
        if count(key, 300) == 5:
            alert("BRUTE_FORCE", "high", a.username)
        return error("wrong username or password", 401)
    g.user = a.username

@app.before_request
def guard():
    if request.endpoint != "register":
        return authenticate()

@app.post("/register")
def register():
    d = request.get_json(silent=True) or {}
    name, pw, pub = d.get("username", ""), d.get("password", ""), d.get("public_key", "")
    if not re.fullmatch(r"\w{3,20}", name) or len(pw) < 8 or "PUBLIC KEY" not in pub:
        return error("username 3-20 chars, password 8+ chars", 400)
    try:
        with db() as c:
            c.execute("INSERT INTO users VALUES(?,?,?)", (name, generate_password_hash(pw), pub))
    except sqlite3.IntegrityError:
        audit("register", "fail", name)
        return error("user exists", 409)
    audit("register", "success", name)
    return jsonify(ok=True)

@app.get("/key/<name>")
def get_key(name):
    row = db().execute("SELECT pub FROM users WHERE name=?", (name,)).fetchone()
    return jsonify(public_key=row[0]) if row else error("no such user", 404)

@app.post("/files")
def upload():
    d = request.get_json(silent=True) or {}
    if not all(isinstance(d.get(k), str) for k in ("recipient", "name", "key", "nonce", "data", "signature")):
        return error("bad request", 400)
    if not db().execute("SELECT 1 FROM users WHERE name=?", (d["recipient"],)).fetchone():
        return error("no such user", 404)
    fid = uuid.uuid4().hex
    d["sender"] = g.user
    with open(f"data/{fid}.json", "w") as f:
        json.dump(d, f)
    with db() as c:
        c.execute("INSERT INTO files VALUES(?,?,?,?)", (fid, g.user, d["recipient"], d["name"]))
    audit("upload", "success", file_id=fid, recipient=d["recipient"])
    return jsonify(id=fid)

@app.get("/files")
def inbox():
    rows = db().execute("SELECT id,sender,name FROM files WHERE recipient=?", (g.user,)).fetchall()
    audit("list", "success")
    return jsonify([dict(id=r[0], sender=r[1], name=r[2]) for r in rows])

@app.get("/files/<fid>")
def download(fid):
    row = db().execute("SELECT recipient FROM files WHERE id=?", (fid,)).fetchone()
    if not row or row[0] != g.user:
        audit("download", "denied", file_id=fid)
        alert("UNAUTHORIZED_ACCESS", "medium", g.user)
        return error("not found", 404)
    if count(("dl", g.user), 60) == 11:
        alert("MASS_DOWNLOAD", "medium", g.user)
    audit("download", "success", file_id=fid)
    with open(f"data/{fid}.json") as f:
        return jsonify(json.load(f))

def make_cert():
    if os.path.exists("cert.pem"):
        return
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    with open("key.pem", "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open("cert.pem", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

if __name__ == "__main__":
    make_cert()
    app.run(host="127.0.0.1", port=5000, ssl_context=("cert.pem", "key.pem"))
