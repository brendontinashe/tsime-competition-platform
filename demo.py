#!/usr/bin/env python3
"""
End to end demonstration of the ZB-36 prototype.

Runs the whole pilot acceptance path and then tries to break it, printing what
actually happened. Everything printed is a real response from the app or a real
check against the files on disk. Nothing here is a mock.
"""
from __future__ import annotations

import csv
import io
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

import app as A

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
KEY = ROOT / "secrets" / "scorer.key"
SLUG = "crop-yield"
TOKEN = {"X-Admin-Token": A.ADMIN_TOKEN}

RULE = "0.6*x1 + 0.5*x2 + 0.4*x3 + 0.3*x4 - 0.05*x5"


def build_data(n: int = 1000):
    rng = random.Random(7)
    rows = []
    for i in range(1, n * 2 + 1):
        x = [round(rng.random(), 4) for _ in range(6)]
        z = 0.6 * x[0] + 0.5 * x[1] + 0.4 * x[2] + 0.3 * x[3] - 0.05 * x[4] + rng.uniform(-0.12, 0.12)
        rows.append((str(i), x, 1 if z > 0.75 else 0))

    train, test, solution = rows[:n], rows[n:], rows[n:]
    buf = lambda: io.StringIO()

    b = buf()
    w = csv.writer(b)
    w.writerow(["id", "x1", "x2", "x3", "x4", "x5", "x6", "target"])
    for rid, x, y in train:
        w.writerow([rid, *x, y])
    train_csv = b.getvalue()

    b = buf()
    w = csv.writer(b)
    w.writerow(["id", "x1", "x2", "x3", "x4", "x5", "x6"])
    for rid, x, _ in test:
        w.writerow([rid, *x])
    test_csv = b.getvalue()

    b = buf()
    w = csv.writer(b)
    w.writerow(["id", "target"])
    for rid, _, y in solution:
        w.writerow([rid, y])
    solution_csv = b.getvalue()

    def predict(seed: float, error_rate: float):
        er = random.Random(seed)
        out = []
        for rid, x, _ in test:
            z = 0.6 * x[0] + 0.5 * x[1] + 0.4 * x[2] + 0.3 * x[3] - 0.05 * x[4]
            p = 1 if z > 0.75 else 0
            if er.random() < error_rate:
                p = 1 - p
            out.append((rid, p))
        return out

    return train_csv, test_csv, solution_csv, predict


def csv_text(rows, header=("id", "target")) -> str:
    b = io.StringIO()
    w = csv.writer(b, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)
    return b.getvalue()


def head(n: int = 64) -> str:
    return "=" * n


def show(label: str, r, limit: int = 300):
    try:
        body = r.json()
    except Exception:
        body = r.text[:200]
    text = json.dumps(body, indent=2) if isinstance(body, (dict, list)) else str(body)
    if len(text) > limit:
        text = text[:limit].rstrip() + " ..."
    print(f"  {label}\n    HTTP {r.status_code}  {text}")


def main() -> None:
    print(head(), flush=True)
    print("ZB-36 PROTOTYPE: end to end run")
    print(head())

    if DATA.exists():
        shutil.rmtree(DATA)
    if KEY.exists():
        KEY.unlink()
    subprocess.run([sys.executable, str(A.WORKER), "init-key"], check=True)

    train_csv, test_csv, solution_csv, predict = build_data()
    A.init_db()
    client = TestClient(A.app)

    print("\n[1] Organiser creates a competition, uploading three files")
    r = client.post("/admin/competitions", headers=TOKEN,
                    data={"slug": SLUG, "name": "Zimbabwe Crop Yield Prediction",
                          "daily_cap": "6", "total_cap": "50"},
                    files={"training": ("train.csv", train_csv, "text/csv"),
                           "test": ("test.csv", test_csv, "text/csv"),
                           "solution": ("solution.csv", solution_csv, "text/csv")})
    show("create", r)
    assert r.status_code == 200, r.text

    print("\n[2] Can the web application read the answers?")
    con = A.db()
    blob = con.execute("SELECT nonce, ciphertext FROM solution_blob").fetchone()
    con.close()
    db_bytes = A.DB.read_bytes()
    on_disk = [p.name for p in DATA.rglob("*") if p.is_file() and solution_csv.encode()[:200] in p.read_bytes()]
    print(f"  ciphertext stored: {len(blob['ciphertext'])} bytes, nonce {len(blob['nonce'])} bytes")
    print(f"  plaintext found in the database file: {solution_csv.encode()[:200] in db_bytes}")
    print(f"  plaintext found in any file under data/: {on_disk or 'no'}")
    print(f"  app.py references the key path: {'scorer.key' in Path('app.py').read_text()}")
    print(f"  key file mode: {oct(KEY.stat().st_mode & 0o777)}")
    assert solution_csv.encode()[:200] not in db_bytes
    assert not on_disk
    assert "scorer.key" not in Path("app.py").read_text()

    print("\n[3] Worker refuses to run if the key is world readable")
    KEY.chmod(0o644)
    p = subprocess.run([sys.executable, str(A.WORKER), "encrypt"], input="id,target\n1,0\n",
                       capture_output=True, text=True)
    print(f"  exit {p.returncode}: {p.stderr.strip()}")
    assert p.returncode != 0
    KEY.chmod(0o600)

    print("\n[4] A valid submission is validated, scored and ranked, timing included")
    t0 = time.perf_counter()
    r = client.post(f"/competitions/{SLUG}/submissions",
                    data={"email": "alice@example.com", "phone": "0771234567", "team_name": "Tsime Labs"},
                    files={"file": ("pred_v1.csv", csv_text(predict(3, 0.12)), "text/csv")})
    elapsed = time.perf_counter() - t0
    show("submission v1", r)
    assert r.status_code == 200, r.text
    print(f"  round trip including validation and scoring: {elapsed * 1000:.0f} ms")

    print("\n[5] Same person, second email account, tries a different team")
    r = client.post(f"/competitions/{SLUG}/submissions",
                    data={"email": "alice.work+ml@gmail.com", "phone": "+263 77 123 4567",
                          "team_name": "NUST Syndicate"},
                    files={"file": ("pred_v2.csv", csv_text(predict(4, 0.05)), "text/csv")})
    show("second account, different team", r)
    assert r.status_code == 409

    print("\n[6] Same person, second account, correct team: allowed, but shares the identity and the caps")
    r = client.post(f"/competitions/{SLUG}/submissions",
                    data={"email": "alice.work+ml@gmail.com", "phone": "+263 77 123 4567",
                          "team_name": "Tsime Labs"},
                    files={"file": ("pred_v2.csv", csv_text(predict(4, 0.05)), "text/csv")})
    show("second account, same team", r)
    assert r.status_code == 200
    con = A.db()
    ids = con.execute("SELECT DISTINCT identity_id FROM submission").fetchall()
    accts = con.execute("SELECT COUNT(*) FROM account").fetchone()[0]
    con.close()
    print(f"  accounts on file: {accts}, distinct identities used for submissions: {len(ids)}")
    assert len(ids) == 1, "two accounts must collapse to one identity"

    print("\n[7] A second person, own phone, own team")
    r = client.post(f"/competitions/{SLUG}/submissions",
                    data={"email": "carol@example.com", "phone": "0782000111",
                          "team_name": "Mhondoro Analytics"},
                    files={"file": ("pred_carol.csv", csv_text(predict(9, 0.09)), "text/csv")})
    show("carol v1", r)
    assert r.status_code == 200

    print("\n[8] Bad files are rejected with actionable messages, and nothing row level")
    good = predict(3, 0.12)
    dup = list(good)
    dup[49] = (good[9][0], dup[49][1])
    blank = list(good)
    blank[867] = (blank[867][0], "")
    label = list(good)
    label[43] = (label[43][0], "yes")
    bad = {
        "wrong columns": ("pred.csv", "id,prediction\n1001,0\n1002,1\n"),
        "duplicate ids": ("pred.csv", csv_text(dup)),
        "empty prediction": ("pred.csv", csv_text(blank)),
        "label out of range": ("pred.csv", csv_text(label)),
    }
    for i, (label, (fname, body)) in enumerate(bad.items(), start=3):
        r = client.post(f"/competitions/{SLUG}/submissions",
                        data={"email": "alice@example.com", "phone": "0771234567", "team_name": "Tsime Labs"},
                        files={"file": (fname, body, "text/csv")})
        show(f"{label} (v{i})", r, limit=420)
        assert r.status_code == 422, r.text

    print("\n[9] Row count mismatch and unknown IDs, from the second person")
    carol = predict(9, 0.09)
    r = client.post(f"/competitions/{SLUG}/submissions",
                    data={"email": "carol@example.com", "phone": "0782000111", "team_name": "Mhondoro Analytics"},
                    files={"file": ("pred_short.csv", csv_text(carol[:-5]), "text/csv")})
    show("missing rows", r, limit=500)

    r = client.post(f"/competitions/{SLUG}/submissions",
                    data={"email": "carol@example.com", "phone": "0782000111", "team_name": "Mhondoro Analytics"},
                    files={"file": ("pred_extra.csv", csv_text(carol + [("999999", 1)]), "text/csv")})
    show("unknown id", r, limit=420)

    print("\n[10a] A non CSV file is refused by extension")
    r = client.post(f"/competitions/{SLUG}/submissions",
                    data={"email": "carol@example.com", "phone": "0782000111", "team_name": "Mhondoro Analytics"},
                    files={"file": ("predictions.xlsx", b"PK\x03\x04not,a,csv", "application/vnd.ms-excel")})
    show("xlsx upload", r, limit=420)
    assert r.status_code == 422

    print("\n[10] The daily cap, counted on the identity")
    r = client.post(f"/competitions/{SLUG}/submissions",
                    data={"email": "alice@example.com", "phone": "0771234567", "team_name": "Tsime Labs"},
                    files={"file": ("pred_v7.csv", csv_text(predict(3, 0.3)), "text/csv")})
    show("alice v7", r)
    assert r.status_code == 429
    print("  carol, a different identity, still has her own quota:")
    r = client.post(f"/competitions/{SLUG}/submissions",
                    data={"email": "carol@example.com", "phone": "0782000111", "team_name": "Mhondoro Analytics"},
                    files={"file": ("pred_carol2.csv", csv_text(predict(12, 0.30)), "text/csv")})
    show("carol v2", r)
    assert r.status_code == 200

    print("\n[11] Leaderboard: best valid score per team")
    r = client.get(f"/competitions/{SLUG}/leaderboard")
    print(json.dumps(r.json(), indent=2))
    board = r.json()["leaderboard"]
    assert board[0]["team"] == "Tsime Labs"
    assert set(board[0]) == {"rank", "team", "best_score", "best_version", "last_updated"}, "no row level fields"

    print("\n[12] Organiser audit trail")
    r = client.get(f"/competitions/{SLUG}/audit", headers=TOKEN)
    for s in r.json()["submissions"]:
        print(f"  v{s['version']:<2} {s['team']:<20} {s['identity']:<15} "
              f"{s['status']:<9} {str(s['score']):<8} {s['filename']}")

    con = A.db()
    codes = con.execute("SELECT code, COUNT(*) FROM submission_event GROUP BY code").fetchall()
    con.close()
    print("\n  validation message codes recorded: " +
          ", ".join(f"{c[0]}={c[1]}" for c in codes))

    print("\n" + head())
    print("All assertions passed. Every number above came from a real run.")
    print(head())


if __name__ == "__main__":
    main()
