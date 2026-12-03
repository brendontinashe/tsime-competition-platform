#!/usr/bin/env python3
"""
ZB-36 prototype: competition platform with a separated scoring worker.

What is real here, and testable:
  * the solution CSV is encrypted with AES-256-GCM before it is stored
  * the web process never holds the key and never imports it; encryption and
    scoring both happen in scorer_worker.py, invoked as a child process
  * validation errors describe the participant's file only, never the answers
  * one aggregate number comes back per submission, no row level feedback
  * daily and total caps are keyed on verified identity, not on account
  * one team per person per competition, enforced by a unique index

What is deliberately simple because this is a prototype: SQLite instead of
PostgreSQL, no OTP sender (a phone is taken as verified), no Celery.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import JSONResponse

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
SUBS = DATA / "submissions"
DB = DATA / "zbif.db"
WORKER = ROOT / "scorer_worker.py"
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "dev-admin-token")
MAX_BYTES = 100 * 1024 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS competition (
  id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  metric TEXT NOT NULL DEFAULT 'accuracy', daily_cap INTEGER NOT NULL DEFAULT 5,
  total_cap INTEGER NOT NULL DEFAULT 50, opens_at TEXT, closes_at TEXT,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dataset (
  competition_id INTEGER NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL,
  rows INTEGER NOT NULL, sha256 TEXT NOT NULL, PRIMARY KEY (competition_id, kind));
CREATE TABLE IF NOT EXISTS solution_blob (
  competition_id INTEGER PRIMARY KEY, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL,
  key_id TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS account (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL, email_norm TEXT UNIQUE NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identity (
  id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, phone_e164 TEXT UNIQUE NOT NULL,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS team (
  id INTEGER PRIMARY KEY, competition_id INTEGER NOT NULL, name TEXT NOT NULL,
  created_at TEXT NOT NULL, UNIQUE (competition_id, name));
CREATE TABLE IF NOT EXISTS team_member (
  competition_id INTEGER NOT NULL, team_id INTEGER NOT NULL, identity_id INTEGER NOT NULL,
  joined_at TEXT NOT NULL, UNIQUE (competition_id, identity_id));
CREATE TABLE IF NOT EXISTS submission (
  id INTEGER PRIMARY KEY, competition_id INTEGER NOT NULL, team_id INTEGER NOT NULL,
  identity_id INTEGER NOT NULL, path TEXT NOT NULL, filename TEXT NOT NULL,
  sha256 TEXT NOT NULL, rows INTEGER NOT NULL, version INTEGER NOT NULL,
  status TEXT NOT NULL, score REAL, rows_scored INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS submission_event (
  id INTEGER PRIMARY KEY, submission_id INTEGER NOT NULL, code TEXT NOT NULL,
  detail TEXT, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS score (
  id INTEGER PRIMARY KEY, submission_id INTEGER NOT NULL, competition_id INTEGER NOT NULL,
  metric TEXT NOT NULL, value REAL NOT NULL, rows_scored INTEGER NOT NULL,
  scorer_version TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT,
  detail TEXT, at TEXT NOT NULL);
"""

app = FastAPI(title="ZBIF ZB-36 prototype", version="1.0")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def db() -> sqlite3.Connection:
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init_db() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    SUBS.mkdir(parents=True, exist_ok=True)
    con = db()
    con.executescript(SCHEMA)
    con.commit()
    con.close()


def audit(actor: str, action: str, target: str = "", detail: str = "",
          con: sqlite3.Connection | None = None) -> None:
    own = con is None
    if own:
        con = db()
    con.execute("INSERT INTO audit_log (actor, action, target, detail, at) VALUES (?,?,?,?,?)",
                (actor, action, target, detail, now()))
    if own:
        con.commit()
        con.close()


def norm_email(email: str) -> str:
    email = email.strip().lower()
    local, _, domain = email.partition("@")
    local = local.split("+", 1)[0]
    if domain in {"gmail.com", "googlemail.com"}:
        local = local.replace(".", "")
        domain = "gmail.com"
    return f"{local}@{domain}"


def norm_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if digits.startswith("00263"):
        digits = digits[2:]
    if digits.startswith("0"):
        digits = "263" + digits[1:]
    if not digits.startswith("263"):
        digits = "263" + digits
    if not re.fullmatch(r"2637[1378]\d{7}", digits):
        raise HTTPException(422, detail={"errors": [f"Phone must be a Zimbabwean mobile number, got {raw}."]})
    return "+" + digits


def test_rows(slug: str) -> tuple[set[str], int]:
    con = db()
    row = con.execute(
        "SELECT d.path, d.rows FROM dataset d JOIN competition c ON c.id = d.competition_id "
        "WHERE c.slug = ? AND d.kind = 'test'", (slug,)).fetchone()
    con.close()
    if row is None:
        raise HTTPException(404, "competition not found")
    ids = set()
    with (ROOT / row["path"]).open(newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            ids.add(r["id"].strip())
    return ids, row["rows"]


def validate(raw: bytes, filename: str, expected_ids: set[str], expected_rows: int) -> list[str]:
    """Return a list of human readable problems. Talks about the file, never the answers."""
    errors: list[str] = []
    ext = Path(filename).suffix.lower()
    if ext != ".csv":
        return [f"File must be a .csv. Received {ext or 'no extension'}."]
    if len(raw) > MAX_BYTES:
        return [f"File is {len(raw) / 1024 / 1024:.0f} MB. The limit for this competition is 100 MB."]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ["File is not valid UTF-8 text. Save it as CSV UTF-8 and try again."]

    reader = csv.DictReader(io.StringIO(text))
    header = [(h or "").strip() for h in (reader.fieldnames or [])]
    missing = [c for c in ("id", "target") if c not in header]
    if missing:
        return [f"Missing column: {missing[0]}. Expected exactly: id, target."]
    extra = [c for c in header if c not in ("id", "target")]
    if extra:
        return [f"Unknown column: {extra[0]}. Expected exactly: id, target."]

    rows = list(reader)
    if len(rows) != expected_rows:
        got = {str(r.get("id", "")).strip() for r in rows}
        lost = sorted(expected_ids - got)[:3]
        more = len(expected_ids - got) - len(lost)
        tail = f", and {more} more" if more > 0 else ""
        errors.append(f"Expected {expected_rows} rows. Found {len(rows)}. "
                      + (f"Missing IDs: {', '.join(lost)}{tail}." if lost else "Row count does not match the test set."))

    seen: dict[str, int] = {}
    dups: list[str] = []
    blanks: list[str] = []
    bad_labels: list[str] = []
    for i, r in enumerate(rows, start=2):
        rid = str(r.get("id", "")).strip()
        guess = str(r.get("target", "")).strip()
        if rid in seen and rid not in dups:
            dups.append(rid)
        seen[rid] = i
        if guess == "":
            blanks.append(f"Row {i} has no prediction.")
        elif guess not in ("0", "1"):
            bad_labels.append(f'Column target must be 0 or 1. Row {i} contains "{guess}".')

    if dups:
        shown = ", ".join(dups[:3])
        errors.append(f"Duplicate IDs: {shown}. Each ID must appear once.")
    unknown = sorted(seen.keys() - expected_ids)
    if unknown:
        shown = ", ".join(unknown[:3])
        more = len(unknown) - 3
        errors.append(f"Unknown IDs not in the test set: {shown}" + (f", and {more} more." if more > 0 else "."))
    errors.extend(blanks[:3])
    errors.extend(bad_labels[:3])
    return errors


def resolve_identity(con: sqlite3.Connection, email: str, phone: str) -> sqlite3.Row:
    email_norm = norm_email(email)
    acct = con.execute("SELECT * FROM account WHERE email_norm = ?", (email_norm,)).fetchone()
    if acct is None:
        con.execute("INSERT INTO account (email, email_norm, verified, created_at) VALUES (?,?,1,?)",
                    (email.strip(), email_norm, now()))
        acct = con.execute("SELECT * FROM account WHERE email_norm = ?", (email_norm,)).fetchone()
        audit("system", "account.created", email_norm, con=con)
    if not acct["verified"]:
        raise HTTPException(403, detail={"errors": ["Verify your email address before you submit."]})

    e164 = norm_phone(phone)
    ident = con.execute("SELECT * FROM identity WHERE phone_e164 = ?", (e164,)).fetchone()
    if ident is None:
        con.execute("INSERT INTO identity (account_id, phone_e164, created_at) VALUES (?,?,?)",
                    (acct["id"], e164, now()))
        ident = con.execute("SELECT * FROM identity WHERE phone_e164 = ?", (e164,)).fetchone()
        audit("system", "identity.verified", e164, con=con)
    elif ident["account_id"] != acct["id"]:
        # Second account, same human. Same identity, so same caps and same team.
        audit("system", "identity.reused_across_accounts", e164, f"account {acct['id']}", con=con)
    return ident


@app.post("/admin/competitions")
async def create_competition(
    slug: str = Form(...),
    name: str = Form(...),
    daily_cap: int = Form(5),
    total_cap: int = Form(50),
    opens_at: str = Form(""),
    closes_at: str = Form(""),
    training: UploadFile = File(...),
    test: UploadFile = File(...),
    solution: UploadFile = File(...),
    x_admin_token: str = Header(default=""),
):
    if x_admin_token != ADMIN_TOKEN:
        raise HTTPException(401, "admin token required")
    init_db()
    con = db()
    if con.execute("SELECT 1 FROM competition WHERE slug = ?", (slug,)).fetchone():
        con.close()
        raise HTTPException(409, f"competition {slug} already exists")

    train_raw = await training.read()
    test_raw = await test.read()
    solution_raw = await solution.read()

    # Solution header check, then straight into the worker. Plaintext never touches disk.
    head = io.StringIO(solution_raw.decode("utf-8", "replace")).readline().strip().replace(" ", "")
    if head != "id,target":
        con.close()
        raise HTTPException(422, detail={"errors": [f"Solution header must be id,target, got {head}."]})

    proc = subprocess.run([sys.executable, str(WORKER), "encrypt"], input=solution_raw,
                          capture_output=True, check=True)
    sealed = json.loads(proc.stdout)
    import base64
    nonce = base64.b64decode(sealed["nonce"])
    ciphertext = base64.b64decode(sealed["ciphertext"])

    ds = DATA / slug
    ds.mkdir(parents=True, exist_ok=True)
    (ds / "train.csv").write_bytes(train_raw)
    (ds / "test.csv").write_bytes(test_raw)

    with (ds / "test.csv").open(newline="", encoding="utf-8") as fh:
        test_count = sum(1 for _ in csv.DictReader(fh))

    cur = con.execute(
        "INSERT INTO competition (slug, name, metric, daily_cap, total_cap, opens_at, closes_at, created_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (slug, name, "accuracy", daily_cap, total_cap, opens_at, closes_at, now()))
    cid = cur.lastrowid
    for kind, raw, fname in (("training", train_raw, "train.csv"), ("test", test_raw, "test.csv")):
        con.execute("INSERT INTO dataset (competition_id, kind, path, rows, sha256) VALUES (?,?,?,?,?)",
                    (cid, kind, f"data/{slug}/{fname}",
                     sum(1 for _ in csv.DictReader(io.StringIO(raw.decode("utf-8")))),
                     hashlib.sha256(raw).hexdigest()))
    con.execute("INSERT INTO solution_blob (competition_id, nonce, ciphertext, key_id, created_at) VALUES (?,?,?,?,?)",
                (cid, nonce, ciphertext, "zbif-2026-01", now()))
    con.commit()
    con.close()
    audit("organiser", "competition.created", slug)
    audit("organiser", "solution.encrypted", slug, f"{sealed['plaintext_bytes']} bytes sealed, key zbif-2026-01")
    return {"competition": slug, "rows": test_count,
            "solution": "encrypted at rest", "bytes_stored": len(ciphertext)}


@app.post("/competitions/{slug}/submissions")
async def submit(
    slug: str,
    file: UploadFile = File(...),
    email: str = Form(...),
    phone: str = Form(...),
    team_name: str = Form(...),
):
    con = db()
    comp = con.execute("SELECT * FROM competition WHERE slug = ?", (slug,)).fetchone()
    if comp is None:
        con.close()
        raise HTTPException(404, "competition not found")
    ident = resolve_identity(con, email, phone)

    # caps are counted on the identity, so a second account changes nothing
    today = datetime.now(timezone.utc).date().isoformat()
    used_today = con.execute(
        "SELECT COUNT(*) FROM submission WHERE competition_id=? AND identity_id=? AND substr(created_at,1,10)=?",
        (comp["id"], ident["id"], today)).fetchone()[0]
    used_total = con.execute(
        "SELECT COUNT(*) FROM submission WHERE competition_id=? AND identity_id=?",
        (comp["id"], ident["id"])).fetchone()[0]
    if used_today >= comp["daily_cap"]:
        con.close()
        raise HTTPException(429, detail={"errors": [
            f"Daily limit reached: {used_today} of {comp['daily_cap']} submissions used today. "
            "The limit is per verified person and resets at midnight CAT."]})
    if used_total >= comp["total_cap"]:
        con.close()
        raise HTTPException(429, detail={"errors": [
            f"Competition limit reached: {used_total} of {comp['total_cap']} submissions used."]})

    member = con.execute("SELECT team_id FROM team_member WHERE competition_id=? AND identity_id=?",
                         (comp["id"], ident["id"])).fetchone()
    if member is None:
        team = con.execute("SELECT id FROM team WHERE competition_id=? AND name=?",
                           (comp["id"], team_name.strip())).fetchone()
        if team is None:
            tid = con.execute("INSERT INTO team (competition_id, name, created_at) VALUES (?,?,?)",
                              (comp["id"], team_name.strip(), now())).lastrowid
        else:
            tid = team["id"]
        con.execute("INSERT INTO team_member (competition_id, team_id, identity_id, joined_at) VALUES (?,?,?,?)",
                    (comp["id"], tid, ident["id"], now()))
        audit("participant", "team.joined", f"{slug}:{team_name}", f"identity {ident['id']}", con=con)
    else:
        tid = member["team_id"]
        current = con.execute("SELECT name FROM team WHERE id=?", (tid,)).fetchone()["name"]
        if current != team_name.strip():
            con.close()
            raise HTTPException(409, detail={"errors": [
                f"You already belong to a team in this competition ({current}). "
                "One team per person per competition. Ask the organiser for an exception."]})

    raw = await file.read()
    expected_ids, expected_rows = test_rows(slug)
    errors = validate(raw, file.filename or "", expected_ids, expected_rows)

    version = con.execute("SELECT COUNT(*)+1 FROM submission WHERE team_id=? AND competition_id=?",
                          (tid, comp["id"])).fetchone()[0]
    sha = hashlib.sha256(raw).hexdigest()
    path = SUBS / f"{sha[:16]}.csv"
    path.write_bytes(raw)  # participant file, not the answer file
    status = "rejected" if errors else "pending"
    sid = con.execute(
        "INSERT INTO submission (competition_id, team_id, identity_id, path, filename, sha256, rows, "
        "version, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (comp["id"], tid, ident["id"], str(path.relative_to(ROOT)), file.filename or "upload.csv",
         sha, len(raw), version, status, now())).lastrowid
    con.commit()

    if errors:
        for e in errors:
            con.execute("INSERT INTO submission_event (submission_id, code, detail, at) VALUES (?,?,?,?)",
                        (sid, code_for(e), e, now()))
        con.commit()
        con.close()
        audit("participant", "submission.rejected", f"{slug}:v{version}", "; ".join(errors))
        return JSONResponse(status_code=422, content={"submission": sid, "version": version,
                                                      "status": "rejected", "errors": errors})

    con.close()
    proc = subprocess.run([sys.executable, str(WORKER), "score",
                           "--competition", str(comp["id"]), "--submission", str(sid)],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise HTTPException(500, f"scoring failed: {proc.stderr.strip()[:200]}")
    result = json.loads(proc.stdout)
    audit("scorer", "submission.scored", f"{slug}:v{version}", f"accuracy {result['score']}")
    return {"submission": sid, "version": version, "status": "scored",
            "metric": "accuracy", "score": result["score"], "rows_scored": result["rows_scored"],
            "note": "Only the aggregate score is returned. No row level results are exposed."}


def code_for(message: str) -> str:
    if message.startswith("File must be"):
        return "bad_extension"
    if message.startswith("File is"):
        return "too_large"
    if message.startswith("Missing column"):
        return "missing_column"
    if message.startswith("Unknown column"):
        return "extra_column"
    if message.startswith("Expected"):
        return "row_count"
    if message.startswith("Duplicate"):
        return "duplicate_ids"
    if message.startswith("Unknown IDs"):
        return "unknown_ids"
    if "no prediction" in message:
        return "empty_value"
    return "bad_label"


@app.get("/competitions/{slug}/leaderboard")
def leaderboard(slug: str):
    con = db()
    comp = con.execute("SELECT * FROM competition WHERE slug=?", (slug,)).fetchone()
    if comp is None:
        con.close()
        raise HTTPException(404, "competition not found")
    rows = con.execute("""
        SELECT team, best, version, updated FROM (
          SELECT t.name AS team, s.score AS best, s.version AS version, s.created_at AS updated,
                 ROW_NUMBER() OVER (PARTITION BY t.id ORDER BY s.score DESC, s.created_at ASC) AS rn
          FROM submission s JOIN team t ON t.id = s.team_id
          WHERE s.competition_id = ? AND s.status = 'scored'
        ) WHERE rn = 1 ORDER BY best DESC, updated ASC""", (comp["id"],)).fetchall()
    con.close()
    board = [{"rank": i + 1, "team": r["team"], "best_score": round(r["best"], 4),
              "best_version": r["version"], "last_updated": r["updated"]}
             for i, r in enumerate(rows)]
    return {"competition": comp["name"], "metric": comp["metric"], "teams": len(board), "leaderboard": board}


@app.get("/competitions/{slug}/audit")
def audit_trail(slug: str, x_admin_token: str = Header(default="")):
    if x_admin_token != ADMIN_TOKEN:
        raise HTTPException(401, "admin token required")
    con = db()
    comp = con.execute("SELECT id FROM competition WHERE slug=?", (slug,)).fetchone()
    if comp is None:
        con.close()
        raise HTTPException(404, "competition not found")
    rows = con.execute("""
        SELECT s.id, s.version, t.name AS team, i.phone_e164 AS identity, s.status, s.score,
               s.filename, s.rows, s.created_at
        FROM submission s JOIN team t ON t.id=s.team_id JOIN identity i ON i.id=s.identity_id
        WHERE s.competition_id=? ORDER BY s.id""", (comp["id"],)).fetchall()
    con.close()
    return {"submissions": [dict(r) for r in rows]}


@app.get("/health")
def health():
    return {"ok": True}
