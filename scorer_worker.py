#!/usr/bin/env python3
"""
Scoring worker for the ZB-36 prototype.

This process is the only thing in the system that can read the solution file.
It holds the AES-256-GCM key, which lives in secrets/scorer.key (mode 0600).
The web application pipes uploads into this process and never has the key,
which is the property the challenge brief cares about most.

Commands:
  init-key                      generate the key once
  encrypt                       read a solution CSV on stdin, print ciphertext JSON
  score --competition N --submission N
                                decrypt in memory, score one submission, write the score row
"""
from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
KEY_FILE = ROOT / "secrets" / "scorer.key"
DB = DATA / "zbif.db"


def load_key() -> bytes:
    if not KEY_FILE.exists():
        sys.exit("scorer key missing: run `python scorer_worker.py init-key` first")
    mode = KEY_FILE.stat().st_mode & 0o777
    if mode & 0o077:
        sys.exit(f"refusing to start: {KEY_FILE} is mode {oct(mode)}, must be 0600")
    key = bytes.fromhex(KEY_FILE.read_text().strip())
    if len(key) != 32:
        sys.exit("scorer key must be 32 bytes hex")
    return key


def cmd_init_key() -> None:
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if KEY_FILE.exists():
        print("key already exists, leaving it alone")
        return
    KEY_FILE.write_bytes(os.urandom(32).hex().encode())
    KEY_FILE.chmod(0o600)
    print(f"wrote {KEY_FILE} (mode 0600)")


def cmd_encrypt() -> None:
    """Read plaintext CSV bytes on stdin, emit JSON with nonce and ciphertext."""
    key = load_key()
    plaintext = sys.stdin.buffer.read()
    nonce = os.urandom(12)
    sealed = AESGCM(key).encrypt(nonce, plaintext, b"zb36:solution:v1")
    print(json.dumps({
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(sealed).decode(),
        "plaintext_bytes": len(plaintext),
    }))


def cmd_score(competition_id: int, submission_id: int) -> None:
    key = load_key()

    # Read only connection: this process writes nothing except the score row.
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    blob = con.execute(
        "SELECT nonce, ciphertext FROM solution_blob WHERE competition_id = ?",
        (competition_id,),
    ).fetchone()
    sub = con.execute(
        "SELECT path, team_id FROM submission WHERE id = ? AND competition_id = ?",
        (submission_id, competition_id),
    ).fetchone()
    con.close()
    if blob is None or sub is None:
        sys.exit("cannot score: missing solution or submission")

    # Decrypt in memory only. No temp file, no logging of contents.
    plaintext = AESGCM(key).decrypt(
        bytes(blob["nonce"]),
        bytes(blob["ciphertext"]),
        b"zb36:solution:v1",
    )
    truth = {}
    with io.StringIO(plaintext.decode("utf-8")) as fh:
        for row in csv.DictReader(fh):
            truth[row["id"].strip()] = row["target"].strip()

    matched = 0
    total = 0
    sub_path = ROOT / sub["path"]
    with sub_path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            rid = (row.get("id") or "").strip()
            guess = (row.get("target") or "").strip()
            if rid not in truth:
                continue
            total += 1
            if truth[rid] == guess:
                matched += 1

    accuracy = matched / total if total else 0.0

    # The worker writes the score itself: the web role only ever reads it.
    con = sqlite3.connect(DB)
    con.execute(
        "INSERT INTO score (submission_id, competition_id, metric, value, rows_scored, scorer_version, created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (submission_id, competition_id, "accuracy", round(accuracy, 6), total,
         "zb36-1.0", datetime.now(timezone.utc).isoformat(timespec="seconds")),
    )
    con.execute("UPDATE submission SET status='scored', score=?, rows_scored=? WHERE id=?",
                (round(accuracy, 6), total, submission_id))
    con.commit()
    con.close()

    # Only the aggregate leaves this process. No per row correctness, ever.
    print(json.dumps({"score": round(accuracy, 6), "rows_scored": total}))


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-key")
    sub.add_parser("encrypt")
    s = sub.add_parser("score")
    s.add_argument("--competition", type=int, required=True)
    s.add_argument("--submission", type=int, required=True)
    args = ap.parse_args()

    if args.cmd == "init-key":
        cmd_init_key()
    elif args.cmd == "encrypt":
        cmd_encrypt()
    elif args.cmd == "score":
        cmd_score(args.competition, args.submission)


if __name__ == "__main__":
    main()
