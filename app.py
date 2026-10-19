from __future__ import annotations

import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles


ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("AMIGO_DATA_DIR", ROOT / "data")).resolve()
UPLOAD_DIR = DATA_DIR / "uploads"
DB_PATH = DATA_DIR / "amigo.db"
SESSION_HOURS = max(1, int(os.getenv("AMIGO_SESSION_HOURS", "12")))
MAX_UPLOAD = max(1, int(os.getenv("AMIGO_MAX_UPLOAD_MB", "15"))) * 1024 * 1024
SECURE_COOKIE = os.getenv("AMIGO_SECURE_COOKIE", "0") == "1"
SETUP_TOKEN = os.getenv("AMIGO_SETUP_TOKEN", "").strip()
COOKIE = "amigo_session"
ROLES = {"beheerder", "manager", "verkoop", "werkplaats", "administratie", "lezer"}
EDIT_ROLES = {"beheerder", "manager", "verkoop", "werkplaats", "administratie"}
login_attempts: dict[str, list[float]] = {}


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def new_id() -> str:
    return uuid.uuid4().hex


def db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(
 id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clients(
 id TEXT PRIMARY KEY, name TEXT NOT NULL, company TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
 phone TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '', postcode TEXT NOT NULL DEFAULT '',
 city TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vehicles(
 id TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, title TEXT NOT NULL, plate TEXT NOT NULL DEFAULT '',
 vin TEXT NOT NULL DEFAULT '', brand TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '', year INTEGER,
 status TEXT NOT NULL DEFAULT 'Voorraad', ownership TEXT NOT NULL DEFAULT 'Amigo', client_id TEXT REFERENCES clients(id) ON DELETE SET NULL,
 order_number TEXT NOT NULL DEFAULT '', purchase_date TEXT, delivery_date TEXT, purchase_cost INTEGER NOT NULL DEFAULT 0,
 sale_price INTEGER NOT NULL DEFAULT 0, budget INTEGER NOT NULL DEFAULT 0, progress INTEGER NOT NULL DEFAULT 0,
 notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks(
 id TEXT PRIMARY KEY, vehicle_id TEXT REFERENCES vehicles(id) ON DELETE CASCADE, title TEXT NOT NULL,
 department TEXT NOT NULL DEFAULT 'Werkplaats', assignee TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Open',
 priority TEXT NOT NULL DEFAULT 'Normaal', start_date TEXT, due_date TEXT, estimated_hours REAL NOT NULL DEFAULT 0,
 actual_hours REAL NOT NULL DEFAULT 0, description TEXT NOT NULL DEFAULT '', checklist TEXT NOT NULL DEFAULT '[]',
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS finance(
 id TEXT PRIMARY KEY, vehicle_id TEXT REFERENCES vehicles(id) ON DELETE CASCADE, kind TEXT NOT NULL,
 description TEXT NOT NULL, amount INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'Concept',
 document_number TEXT NOT NULL DEFAULT '', entry_date TEXT, due_date TEXT, notes TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS service_cases(
 id TEXT PRIMARY KEY, vehicle_id TEXT REFERENCES vehicles(id) ON DELETE SET NULL,
 client_id TEXT REFERENCES clients(id) ON DELETE SET NULL, title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open',
 priority TEXT NOT NULL DEFAULT 'Normaal', assignee TEXT NOT NULL DEFAULT '', due_date TEXT,
 description TEXT NOT NULL DEFAULT '', resolution TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notes(
 id TEXT PRIMARY KEY, entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, author_id TEXT REFERENCES users(id) ON DELETE SET NULL,
 body TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS documents(
 id TEXT PRIMARY KEY, vehicle_id TEXT NOT NULL REFERENCES vehicles(id) ON DELETE CASCADE, name TEXT NOT NULL,
 stored_name TEXT NOT NULL UNIQUE, mime TEXT NOT NULL, size INTEGER NOT NULL, author_id TEXT REFERENCES users(id) ON DELETE SET NULL,
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS announcements(
 id TEXT PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL, priority TEXT NOT NULL DEFAULT 'Normaal',
 author_id TEXT REFERENCES users(id) ON DELETE SET NULL, published_at TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS knowledge(
 id TEXT PRIMARY KEY, title TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'Proces', summary TEXT NOT NULL DEFAULT '',
 body TEXT NOT NULL, owner TEXT NOT NULL DEFAULT 'Amigo Campers', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events(
 id TEXT PRIMARY KEY, title TEXT NOT NULL, event_date TEXT NOT NULL, start_time TEXT NOT NULL DEFAULT '',
 type TEXT NOT NULL DEFAULT 'Intern', vehicle_id TEXT REFERENCES vehicles(id) ON DELETE SET NULL,
 notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit(
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
 action TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_vehicle ON tasks(vehicle_id);
CREATE INDEX IF NOT EXISTS idx_tasks_due ON tasks(due_date);
CREATE INDEX IF NOT EXISTS idx_finance_vehicle ON finance(vehicle_id);
CREATE INDEX IF NOT EXISTS idx_documents_vehicle ON documents(vehicle_id);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit(created_at DESC);
"""


def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    with db() as con:
        con.executescript(SCHEMA)


def hash_password(password: str) -> str:
    if len(password) < 10:
        raise HTTPException(400, "Gebruik minimaal 10 tekens voor het wachtwoord.")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_hex, digest_hex = stored.split("$", 2)
        if scheme != "scrypt":
            return False
        actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def clean_text(value: Any, limit: int = 5000) -> str:
    value = str(value or "").strip()
    if len(value) > limit:
        raise HTTPException(400, f"Tekst is langer dan {limit} tekens.")
    return value


def clean_int(value: Any, minimum: int = 0, maximum: int = 10**12) -> int:
    try:
        result = int(value or 0)
    except (TypeError, ValueError):
        raise HTTPException(400, "Ongeldig getal.")
    if not minimum <= result <= maximum:
        raise HTTPException(400, "Getal valt buiten het toegestane bereik.")
    return result


def public_user(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    return {k: row[k] for k in ("id", "name", "email", "role", "active", "created_at")}


def audit(con: sqlite3.Connection, user_id: str | None, action: str, entity: str, entity_id: str = "", detail: str = "") -> None:
    con.execute(
        "INSERT INTO audit(user_id,action,entity_type,entity_id,detail,created_at) VALUES(?,?,?,?,?,?)",
        (user_id, action, entity, entity_id, clean_text(detail, 1000), utcnow()),
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="Amigo Bedrijfs-OS", version="1.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        origin = request.headers.get("origin")
        if origin:
            parsed = urlparse(origin)
            if parsed.netloc != request.headers.get("host"):
                return Response("Ongeldige herkomst.", status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    )
    return response


def current_user(request: Request) -> dict[str, Any]:
    token = request.cookies.get(COOKIE, "")
    if not token:
        raise HTTPException(401, "Log opnieuw in.")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db() as con:
        row = con.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1",
            (token_hash, utcnow()),
        ).fetchone()
    if not row:
        raise HTTPException(401, "Sessie verlopen.")
    return dict(row)


def require(*roles: str):
    def dependency(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        if roles and user["role"] not in roles:
            raise HTTPException(403, "Onvoldoende rechten.")
        return user
    return dependency


@app.get("/api/health")
def health():
    return {"status": "ok", "time": utcnow(), "database": DB_PATH.exists()}


@app.get("/api/auth/status")
def auth_status():
    with db() as con:
        count = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    return {"setup_required": count == 0, "setup_token_required": bool(SETUP_TOKEN)}


@app.post("/api/auth/setup", status_code=201)
async def auth_setup(request: Request):
    data = await request.json()
    with db() as con:
        if con.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            raise HTTPException(409, "De eerste beheerder bestaat al.")
        supplied_token = str(data.get("setup_token", ""))
        if SETUP_TOKEN and not hmac.compare_digest(supplied_token, SETUP_TOKEN):
            raise HTTPException(403, "De installatiecode is onjuist.")
        name = clean_text(data.get("name"), 120)
        email = clean_text(data.get("email"), 200).lower()
        if not name or "@" not in email:
            raise HTTPException(400, "Naam en geldig e-mailadres zijn verplicht.")
        user_id, stamp = new_id(), utcnow()
        con.execute(
            "INSERT INTO users(id,name,email,password_hash,role,active,created_at,updated_at) VALUES(?,?,?,?,?,1,?,?)",
            (user_id, name, email, hash_password(str(data.get("password", ""))), "beheerder", stamp, stamp),
        )
        audit(con, user_id, "setup", "system", "", "Eerste beheerder aangemaakt")
    return {"ok": True}


def check_login_rate(ip: str) -> None:
    current = time.time()
    recent = [t for t in login_attempts.get(ip, []) if current - t < 600]
    if len(recent) >= 10:
        raise HTTPException(429, "Te veel inlogpogingen. Probeer later opnieuw.")
    recent.append(current)
    login_attempts[ip] = recent


@app.post("/api/auth/login")
async def login(request: Request, response: Response):
    ip = request.client.host if request.client else "unknown"
    check_login_rate(ip)
    data = await request.json()
    email = clean_text(data.get("email"), 200).lower()
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE email=? AND active=1", (email,)).fetchone()
        if not row or not verify_password(str(data.get("password", "")), row["password_hash"]):
            raise HTTPException(401, "E-mailadres of wachtwoord is onjuist.")
        token, session_id = secrets.token_urlsafe(40), new_id()
        expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).replace(microsecond=0).isoformat()
        con.execute("DELETE FROM sessions WHERE expires_at<=?", (utcnow(),))
        con.execute(
            "INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)",
            (session_id, row["id"], hashlib.sha256(token.encode()).hexdigest(), expires, utcnow()),
        )
        audit(con, row["id"], "login", "session", session_id)
    login_attempts.pop(ip, None)
    response.set_cookie(COOKIE, token, httponly=True, secure=SECURE_COOKIE, samesite="strict", max_age=SESSION_HOURS * 3600, path="/")
    return public_user(row)


@app.post("/api/auth/logout", status_code=204)
def logout(request: Request, response: Response, user: dict[str, Any] = Depends(current_user)):
    token = request.cookies.get(COOKIE, "")
    with db() as con:
        con.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
        audit(con, user["id"], "logout", "session")
    response.delete_cookie(COOKIE, path="/")


@app.get("/api/auth/me")
def me(user: dict[str, Any] = Depends(current_user)):
    return public_user(user)


RESOURCE_CONFIG: dict[str, dict[str, Any]] = {
    "clients": {"fields": ["name", "company", "email", "phone", "address", "postcode", "city", "notes"], "required": ["name"]},
    "vehicles": {"fields": ["code", "title", "plate", "vin", "brand", "model", "year", "status", "ownership", "client_id", "order_number", "purchase_date", "delivery_date", "purchase_cost", "sale_price", "budget", "progress", "notes"], "required": ["code", "title"], "ints": ["year", "purchase_cost", "sale_price", "budget", "progress"]},
    "tasks": {"fields": ["vehicle_id", "title", "department", "assignee", "status", "priority", "start_date", "due_date", "estimated_hours", "actual_hours", "description", "checklist"], "required": ["title"], "floats": ["estimated_hours", "actual_hours"]},
    "finance": {"fields": ["vehicle_id", "kind", "description", "amount", "status", "document_number", "entry_date", "due_date", "notes"], "required": ["kind", "description"], "ints": ["amount"], "finance": True},
    "service_cases": {"fields": ["vehicle_id", "client_id", "title", "status", "priority", "assignee", "due_date", "description", "resolution"], "required": ["title"]},
    "announcements": {"fields": ["title", "body", "priority", "published_at"], "required": ["title", "body"], "manage": True},
    "knowledge": {"fields": ["title", "category", "summary", "body", "owner"], "required": ["title", "body"], "manage": True},
    "events": {"fields": ["title", "event_date", "start_time", "type", "vehicle_id", "notes"], "required": ["title", "event_date"]},
}


def can_edit_resource(user: dict[str, Any], cfg: dict[str, Any]) -> bool:
    if user["role"] in {"beheerder", "manager"}:
        return True
    if cfg.get("manage"):
        return False
    if cfg.get("finance"):
        return user["role"] in {"administratie", "verkoop"}
    return user["role"] in EDIT_ROLES


def normalize_payload(resource: str, payload: dict[str, Any], partial: bool = False) -> dict[str, Any]:
    cfg = RESOURCE_CONFIG[resource]
    out: dict[str, Any] = {}
    for field in cfg["fields"]:
        if partial and field not in payload:
            continue
        value = payload.get(field)
        if field in cfg.get("ints", []):
            maximum = 100 if field == "progress" else 10**12
            out[field] = clean_int(value, 0, maximum)
        elif field in cfg.get("floats", []):
            try:
                out[field] = max(0.0, min(float(value or 0), 100000.0))
            except (TypeError, ValueError):
                raise HTTPException(400, f"Ongeldige waarde voor {field}.")
        elif field == "checklist":
            if isinstance(value, str):
                try:
                    value = json.loads(value)
                except json.JSONDecodeError:
                    value = []
            if not isinstance(value, list) or len(value) > 200:
                raise HTTPException(400, "Ongeldige checklist.")
            out[field] = json.dumps(value, ensure_ascii=False)
        else:
            out[field] = clean_text(value, 12000 if field in {"body", "description", "notes", "resolution"} else 500)
            if out[field] == "":
                out[field] = None if field.endswith("_date") or field in {"client_id", "vehicle_id"} else ""
    for field in cfg.get("required", []):
        if not partial and not out.get(field):
            raise HTTPException(400, f"{field} is verplicht.")
    return out


def decode_row(row: sqlite3.Row) -> dict[str, Any]:
    out = dict(row)
    if "checklist" in out:
        try:
            out["checklist"] = json.loads(out["checklist"] or "[]")
        except json.JSONDecodeError:
            out["checklist"] = []
    return out


@app.get("/api/data/{resource}")
def list_resource(resource: str, q: str = "", vehicle_id: str = "", limit: int = 250, user: dict[str, Any] = Depends(current_user)):
    if resource not in RESOURCE_CONFIG:
        raise HTTPException(404)
    if RESOURCE_CONFIG[resource].get("finance") and user["role"] not in {"beheerder", "manager", "administratie", "verkoop"}:
        raise HTTPException(403, "Geen toegang tot financiële gegevens.")
    fields = RESOURCE_CONFIG[resource]["fields"]
    clauses, params = [], []
    if vehicle_id and "vehicle_id" in fields:
        clauses.append("vehicle_id=?")
        params.append(vehicle_id)
    if q:
        searchable = [f for f in fields if f not in RESOURCE_CONFIG[resource].get("ints", []) and not f.endswith("_id") and f != "checklist"][:8]
        clauses.append("(" + " OR ".join(f"{f} LIKE ?" for f in searchable) + ")")
        params.extend([f"%{q}%"] * len(searchable))
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with db() as con:
        order = "updated_at DESC" if "updated_at" in {r[1] for r in con.execute(f"PRAGMA table_info({resource})")} else "created_at DESC"
        rows = con.execute(f"SELECT * FROM {resource}{where} ORDER BY {order} LIMIT ?", (*params, min(max(limit, 1), 1000))).fetchall()
    return [decode_row(x) for x in rows]


@app.get("/api/data/{resource}/{item_id}")
def get_resource(resource: str, item_id: str, user: dict[str, Any] = Depends(current_user)):
    if resource not in RESOURCE_CONFIG:
        raise HTTPException(404)
    if RESOURCE_CONFIG[resource].get("finance") and user["role"] not in {"beheerder", "manager", "administratie", "verkoop"}:
        raise HTTPException(403)
    with db() as con:
        row = con.execute(f"SELECT * FROM {resource} WHERE id=?", (item_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Niet gevonden.")
    return decode_row(row)


@app.post("/api/data/{resource}", status_code=201)
async def create_resource(resource: str, request: Request, user: dict[str, Any] = Depends(current_user)):
    if resource not in RESOURCE_CONFIG:
        raise HTTPException(404)
    cfg = RESOURCE_CONFIG[resource]
    if not can_edit_resource(user, cfg):
        raise HTTPException(403, "Geen bewerkrechten.")
    values = normalize_payload(resource, await request.json())
    item_id, stamp = new_id(), utcnow()
    values["created_at"] = stamp
    if resource not in {"notes", "documents"}:
        values["updated_at"] = stamp
    if resource == "announcements":
        values["author_id"] = user["id"]
        values["published_at"] = values.get("published_at") or stamp[:10]
    columns = ["id", *values.keys()]
    try:
        with db() as con:
            con.execute(f"INSERT INTO {resource}({','.join(columns)}) VALUES({','.join('?' for _ in columns)})", (item_id, *values.values()))
            audit(con, user["id"], "create", resource, item_id, values.get("title") or values.get("name") or values.get("description") or "")
            row = con.execute(f"SELECT * FROM {resource} WHERE id=?", (item_id,)).fetchone()
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Dit record bestaat al of verwijst naar ontbrekende gegevens.") from exc
    return decode_row(row)


@app.put("/api/data/{resource}/{item_id}")
async def update_resource(resource: str, item_id: str, request: Request, user: dict[str, Any] = Depends(current_user)):
    if resource not in RESOURCE_CONFIG:
        raise HTTPException(404)
    cfg = RESOURCE_CONFIG[resource]
    if not can_edit_resource(user, cfg):
        raise HTTPException(403, "Geen bewerkrechten.")
    values = normalize_payload(resource, await request.json(), partial=True)
    if not values:
        raise HTTPException(400, "Geen wijzigingen ontvangen.")
    values["updated_at"] = utcnow()
    try:
        with db() as con:
            if not con.execute(f"SELECT 1 FROM {resource} WHERE id=?", (item_id,)).fetchone():
                raise HTTPException(404, "Niet gevonden.")
            con.execute(f"UPDATE {resource} SET {','.join(f'{k}=?' for k in values)} WHERE id=?", (*values.values(), item_id))
            audit(con, user["id"], "update", resource, item_id, ", ".join(values.keys()))
            row = con.execute(f"SELECT * FROM {resource} WHERE id=?", (item_id,)).fetchone()
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Wijziging veroorzaakt een conflict.") from exc
    return decode_row(row)


@app.delete("/api/data/{resource}/{item_id}", status_code=204)
def delete_resource(resource: str, item_id: str, user: dict[str, Any] = Depends(require("beheerder", "manager"))):
    if resource not in RESOURCE_CONFIG:
        raise HTTPException(404)
    with db() as con:
        if not con.execute(f"SELECT 1 FROM {resource} WHERE id=?", (item_id,)).fetchone():
            raise HTTPException(404)
        con.execute(f"DELETE FROM {resource} WHERE id=?", (item_id,))
        audit(con, user["id"], "delete", resource, item_id)


@app.get("/api/vehicles/{vehicle_id}/dossier")
def vehicle_dossier(vehicle_id: str, user: dict[str, Any] = Depends(current_user)):
    with db() as con:
        vehicle = con.execute("SELECT v.*,c.name client_name,c.email client_email,c.phone client_phone FROM vehicles v LEFT JOIN clients c ON c.id=v.client_id WHERE v.id=?", (vehicle_id,)).fetchone()
        if not vehicle:
            raise HTTPException(404, "Voertuig niet gevonden.")
        result = dict(vehicle)
        result["tasks"] = [decode_row(x) for x in con.execute("SELECT * FROM tasks WHERE vehicle_id=? ORDER BY due_date,title", (vehicle_id,))]
        if user["role"] in {"beheerder", "manager", "administratie", "verkoop"}:
            result["finance"] = [dict(x) for x in con.execute("SELECT * FROM finance WHERE vehicle_id=? ORDER BY entry_date DESC,created_at DESC", (vehicle_id,))]
        else:
            result["finance"] = []
        result["service"] = [dict(x) for x in con.execute("SELECT * FROM service_cases WHERE vehicle_id=? ORDER BY updated_at DESC", (vehicle_id,))]
        result["notes"] = [dict(x) for x in con.execute("SELECT n.*,u.name author_name FROM notes n LEFT JOIN users u ON u.id=n.author_id WHERE entity_type='vehicle' AND entity_id=? ORDER BY n.created_at DESC", (vehicle_id,))]
        result["documents"] = [dict(x) for x in con.execute("SELECT id,name,mime,size,created_at FROM documents WHERE vehicle_id=? ORDER BY created_at DESC", (vehicle_id,))]
        result["events"] = [dict(x) for x in con.execute("SELECT * FROM events WHERE vehicle_id=? ORDER BY event_date DESC", (vehicle_id,))]
    return result


@app.post("/api/notes", status_code=201)
async def create_note(request: Request, user: dict[str, Any] = Depends(current_user)):
    data = await request.json()
    entity_type, entity_id, body = clean_text(data.get("entity_type"), 40), clean_text(data.get("entity_id"), 64), clean_text(data.get("body"), 5000)
    if entity_type not in {"vehicle", "client", "task", "service"} or not entity_id or not body:
        raise HTTPException(400, "Ongeldige notitie.")
    item_id = new_id()
    with db() as con:
        con.execute("INSERT INTO notes(id,entity_type,entity_id,author_id,body,created_at) VALUES(?,?,?,?,?,?)", (item_id, entity_type, entity_id, user["id"], body, utcnow()))
        audit(con, user["id"], "create", "note", item_id, entity_type)
    return {"id": item_id, "ok": True}


@app.post("/api/vehicles/{vehicle_id}/documents", status_code=201)
async def upload_document(vehicle_id: str, file: UploadFile = File(...), user: dict[str, Any] = Depends(current_user)):
    if user["role"] == "lezer":
        raise HTTPException(403)
    original = Path(file.filename or "bestand").name
    if not original or len(original) > 240:
        raise HTTPException(400, "Ongeldige bestandsnaam.")
    with db() as con:
        if not con.execute("SELECT 1 FROM vehicles WHERE id=?", (vehicle_id,)).fetchone():
            raise HTTPException(404)
    content = await file.read(MAX_UPLOAD + 1)
    if len(content) > MAX_UPLOAD:
        raise HTTPException(413, f"Bestand is groter dan {MAX_UPLOAD // 1024 // 1024} MB.")
    mime = clean_text(file.content_type or mimetypes.guess_type(original)[0] or "application/octet-stream", 150)
    allowed = {"application/pdf", "image/jpeg", "image/png", "image/webp", "text/plain", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
    if mime not in allowed:
        raise HTTPException(415, "Dit bestandstype is niet toegestaan.")
    suffix = Path(original).suffix.lower()[:12]
    stored, item_id = f"{new_id()}{suffix}", new_id()
    target = UPLOAD_DIR / stored
    target.write_bytes(content)
    try:
        with db() as con:
            con.execute("INSERT INTO documents(id,vehicle_id,name,stored_name,mime,size,author_id,created_at) VALUES(?,?,?,?,?,?,?,?)", (item_id, vehicle_id, original, stored, mime, len(content), user["id"], utcnow()))
            audit(con, user["id"], "upload", "document", item_id, original)
    except Exception:
        target.unlink(missing_ok=True)
        raise
    return {"id": item_id, "name": original, "size": len(content), "mime": mime}


@app.get("/api/documents/{document_id}/download")
def download_document(document_id: str, user: dict[str, Any] = Depends(current_user)):
    with db() as con:
        row = con.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
    if not row:
        raise HTTPException(404)
    target = (UPLOAD_DIR / row["stored_name"]).resolve()
    if target.parent != UPLOAD_DIR.resolve() or not target.exists():
        raise HTTPException(404, "Bestand ontbreekt.")
    return FileResponse(target, media_type=row["mime"], filename=row["name"])


@app.delete("/api/documents/{document_id}", status_code=204)
def delete_document(document_id: str, user: dict[str, Any] = Depends(require("beheerder", "manager"))):
    with db() as con:
        row = con.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
        if not row:
            raise HTTPException(404)
        con.execute("DELETE FROM documents WHERE id=?", (document_id,))
        audit(con, user["id"], "delete", "document", document_id, row["name"])
    (UPLOAD_DIR / row["stored_name"]).unlink(missing_ok=True)


@app.get("/api/dashboard")
def dashboard(user: dict[str, Any] = Depends(current_user)):
    today = datetime.now().date().isoformat()
    with db() as con:
        counts = {
            "vehicles": con.execute("SELECT COUNT(*) FROM vehicles WHERE status NOT IN ('Geleverd','Verkocht')").fetchone()[0],
            "clients": con.execute("SELECT COUNT(*) FROM clients").fetchone()[0],
            "tasks_open": con.execute("SELECT COUNT(*) FROM tasks WHERE status NOT IN ('Afgerond','Gereed')").fetchone()[0],
            "tasks_late": con.execute("SELECT COUNT(*) FROM tasks WHERE due_date<? AND status NOT IN ('Afgerond','Gereed')", (today,)).fetchone()[0],
            "service_open": con.execute("SELECT COUNT(*) FROM service_cases WHERE status NOT IN ('Opgelost','Gesloten')").fetchone()[0],
        }
        if user["role"] in {"beheerder", "manager", "administratie", "verkoop"}:
            counts["open_amount"] = con.execute("SELECT COALESCE(SUM(amount),0) FROM finance WHERE kind='Factuur' AND status NOT IN ('Betaald','Geannuleerd')").fetchone()[0]
        tasks = [dict(x) for x in con.execute("SELECT t.*,v.title vehicle_title FROM tasks t LEFT JOIN vehicles v ON v.id=t.vehicle_id WHERE t.status NOT IN ('Afgerond','Gereed') ORDER BY COALESCE(t.due_date,'9999') LIMIT 8")]
        vehicles = [dict(x) for x in con.execute("SELECT v.*,c.name client_name FROM vehicles v LEFT JOIN clients c ON c.id=v.client_id WHERE v.status NOT IN ('Geleverd','Verkocht') ORDER BY COALESCE(v.delivery_date,'9999') LIMIT 8")]
        announcements = [dict(x) for x in con.execute("SELECT a.*,u.name author_name FROM announcements a LEFT JOIN users u ON u.id=a.author_id ORDER BY a.published_at DESC LIMIT 5")]
        events = [dict(x) for x in con.execute("SELECT * FROM events WHERE event_date>=? ORDER BY event_date,start_time LIMIT 8", (today,))]
    return {"counts": counts, "tasks": tasks, "vehicles": vehicles, "announcements": announcements, "events": events}


@app.get("/api/search")
def search(q: str, user: dict[str, Any] = Depends(current_user)):
    q = clean_text(q, 120)
    if len(q) < 2:
        return []
    like = f"%{q}%"
    with db() as con:
        results = [
            *[{"type": "vehicle", "id": x["id"], "title": x["title"], "subtitle": f"{x['plate']} · {x['code']}"} for x in con.execute("SELECT id,title,plate,code FROM vehicles WHERE title LIKE ? OR plate LIKE ? OR vin LIKE ? OR code LIKE ? LIMIT 8", (like,) * 4)],
            *[{"type": "client", "id": x["id"], "title": x["name"], "subtitle": x["company"] or x["email"]} for x in con.execute("SELECT id,name,company,email FROM clients WHERE name LIKE ? OR company LIKE ? OR email LIKE ? LIMIT 6", (like,) * 3)],
            *[{"type": "knowledge", "id": x["id"], "title": x["title"], "subtitle": x["category"]} for x in con.execute("SELECT id,title,category FROM knowledge WHERE title LIKE ? OR summary LIKE ? OR body LIKE ? LIMIT 6", (like,) * 3)],
        ]
    return results[:20]


@app.get("/api/users")
def users(user: dict[str, Any] = Depends(require("beheerder"))):
    with db() as con:
        return [public_user(x) for x in con.execute("SELECT * FROM users ORDER BY name")]


@app.post("/api/users", status_code=201)
async def create_user(request: Request, user: dict[str, Any] = Depends(require("beheerder"))):
    data = await request.json()
    name, email, role = clean_text(data.get("name"), 120), clean_text(data.get("email"), 200).lower(), clean_text(data.get("role"), 30)
    if not name or "@" not in email or role not in ROLES:
        raise HTTPException(400, "Controleer naam, e-mailadres en rol.")
    item_id, stamp = new_id(), utcnow()
    try:
        with db() as con:
            con.execute("INSERT INTO users(id,name,email,password_hash,role,active,created_at,updated_at) VALUES(?,?,?,?,?,1,?,?)", (item_id, name, email, hash_password(str(data.get("password", ""))), role, stamp, stamp))
            audit(con, user["id"], "create", "user", item_id, role)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Dit e-mailadres bestaat al.") from exc
    return {"id": item_id, "name": name, "email": email, "role": role, "active": 1, "created_at": stamp}


@app.put("/api/users/{user_id}")
async def update_user(user_id: str, request: Request, user: dict[str, Any] = Depends(require("beheerder"))):
    data = await request.json()
    updates: dict[str, Any] = {}
    if "role" in data:
        if data["role"] not in ROLES:
            raise HTTPException(400, "Ongeldige rol.")
        updates["role"] = data["role"]
    if "active" in data:
        updates["active"] = 1 if data["active"] else 0
    if data.get("password"):
        updates["password_hash"] = hash_password(str(data["password"]))
    if not updates:
        raise HTTPException(400)
    updates["updated_at"] = utcnow()
    with db() as con:
        if not con.execute("SELECT 1 FROM users WHERE id=?", (user_id,)).fetchone():
            raise HTTPException(404)
        con.execute(f"UPDATE users SET {','.join(f'{k}=?' for k in updates)} WHERE id=?", (*updates.values(), user_id))
        if not updates.get("active", 1) or "password_hash" in updates:
            con.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        audit(con, user["id"], "update", "user", user_id, ", ".join(updates))
    return {"ok": True}


@app.get("/api/audit")
def audit_log(limit: int = 200, user: dict[str, Any] = Depends(require("beheerder", "manager"))):
    with db() as con:
        return [dict(x) for x in con.execute("SELECT a.*,u.name user_name FROM audit a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT ?", (min(max(limit, 1), 1000),))]


@app.post("/api/demo/seed", status_code=201)
def seed_demo(user: dict[str, Any] = Depends(require("beheerder"))):
    with db() as con:
        if con.execute("SELECT COUNT(*) FROM vehicles").fetchone()[0]:
            raise HTTPException(409, "Er bestaan al voertuigen; voorbeelddata is niet toegevoegd.")
        stamp, client_id = utcnow(), new_id()
        con.execute("INSERT INTO clients(id,name,company,email,phone,address,postcode,city,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", (client_id, "Sander & Marieke de Vries", "", "devries@example.com", "06 12345678", "Voorbeeldstraat 12", "2800 AA", "Gouda", "Voorbeelddossier", stamp, stamp))
        vehicles = [
            ("AM-2026-001", "Amigo Urban Adventure", "V-123-AA", "In productie", 68, "2026-11-21"),
            ("AM-2026-002", "Volkswagen Transporter L2H1", "V-456-BB", "Werkvoorbereiding", 24, "2026-12-12"),
            ("AM-2026-003", "Amigo Family Edition", "V-789-CC", "Voorraad", 0, None),
        ]
        for index, (code, title, plate, status, progress, delivery) in enumerate(vehicles):
            vehicle_id = new_id()
            con.execute("INSERT INTO vehicles(id,code,title,plate,status,ownership,client_id,order_number,purchase_date,delivery_date,purchase_cost,sale_price,budget,progress,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (vehicle_id, code, title, plate, status, "Amigo", client_id if index < 2 else None, f"ORD-{2026100+index}", "2026-09-01", delivery, 2250000, 5750000, 1200000, progress, "Voorbeelddata; vervang door werkelijke gegevens.", stamp, stamp))
            for step, department in [("Bus voorbereiden", "Werkplaats"), ("Interieur monteren", "Interieur"), ("Elektra aansluiten", "Elektra"), ("Eindcontrole", "Kwaliteit")]:
                due = (datetime.now().date() + timedelta(days=7 + index * 4)).isoformat()
                con.execute("INSERT INTO tasks(id,vehicle_id,title,department,status,priority,due_date,estimated_hours,description,checklist,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (new_id(), vehicle_id, step, department, "Open", "Normaal", due, 8, "Voorbeeldwerkkaart", "[]", stamp, stamp))
        for title, category, summary, body in [
            ("Van offerte naar order", "Verkoop", "Controleerbare overdracht naar productie.", "Controleer klant, configuratie en prijs. Registreer akkoord, maak de order en koppel een voertuig en planning."),
            ("Werkkaart afronden", "Werkplaats", "Checklist, uren en bewijs compleet maken.", "Vink controles af, boek uren, voeg relevante foto's toe en meld afwijkingen voordat de kaart wordt afgerond."),
            ("Camper aflevergereed", "Kwaliteit", "Laatste controle voor klantoverdracht.", "Rond eindcontrole af, controleer documenten en betalingen en registreer de definitieve overdracht."),
        ]:
            con.execute("INSERT INTO knowledge(id,title,category,summary,body,owner,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)", (new_id(), title, category, summary, body, category, stamp, stamp))
        con.execute("INSERT INTO announcements(id,title,body,priority,author_id,published_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)", (new_id(), "Welkom in Amigo Bedrijfs-OS", "Alle voertuig-, klant- en bedrijfsinformatie staat voortaan in één centrale werkruimte.", "Normaal", user["id"], stamp[:10], stamp, stamp))
        audit(con, user["id"], "seed", "system", "", "Voorbeelddata toegevoegd")
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html")


@app.get("/{path:path}")
def spa(path: str):
    if path.startswith("api/"):
        raise HTTPException(404)
    return FileResponse(ROOT / "static" / "index.html")

