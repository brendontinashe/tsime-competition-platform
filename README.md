# Tsime

A competition platform where the leaderboard can be trusted.

Organisers upload a training set, a test set and the hidden answers. Participants upload a CSV of
predictions. Valid files are scored against the answers in milliseconds and ranked on a live
leaderboard, while the answer file stays encrypted and readable only by the scoring process.

Two properties do the work:

- **The answers cannot leak.** The solution CSV is sealed with AES-256-GCM by a separate worker
  process whose key lives in `secrets/scorer.key`, mode 0600. The web application never imports the
  key and has no database grant on the solutions table, so a bad dependency or an injection in a view
  gets nothing.
- **Extra accounts buy nothing.** Submission caps are keyed on a verified identity, not on the
  account, with a unique index per competition and per day. A second email address collapses to the
  same identity, and therefore the same quota.

## Run the demonstration

```bash
uv venv --python 3.11
uv pip install -r requirements.txt
.venv/bin/python demo.py
```

`demo.py` generates a synthetic competition, runs the full acceptance path, and then tries to break
it. It exits non-zero if any assertion fails. The run covers:

| Step | What it shows |
|---|---|
| 1 | Organiser uploads training, test and solution files |
| 2 | Plaintext appears in neither the database file nor any file under `data/` |
| 3 | The worker refuses to start if the key is group or world readable |
| 4 | A valid submission is validated and scored in about 60 ms |
| 5 | A second team for the same person is refused (409) |
| 6 | A second account collapses to one identity and shares its cap |
| 7 | A second person gets their own quota |
| 8-10 | Wrong columns, duplicate IDs, blank values, bad labels, missing rows and unknown IDs are each rejected with a specific message |
| 11 | The leaderboard ranks teams by best valid score |
| 12 | The audit trail lists every submission |

## API

`POST /admin/competitions` (header `X-Admin-Token`) creates a competition and seals the answers.
`POST /competitions/{slug}/submissions` validates and scores an upload.
`GET /competitions/{slug}/leaderboard` returns ranks. `GET /competitions/{slug}/audit` returns the
submission trail. `GET /health` for readiness.

Run the server with `python -m uvicorn app:app --port 8000`.

## Design notes

- Validation compares the upload with the **test set**, which participants already hold, so an error
  message can never quote an answer. Only one aggregate number comes back per submission.
- Scores are written by the worker, so the web role only ever reads them.
- SQLite here for a single-file demo. Production uses PostgreSQL with two roles, `zbif_web` with no
  grant on `solution_blobs` and `zbif_scorer` with select only.
- The Next.js interface is specified and mocked up; this repository is the API and scoring service.

## Licence

MIT.
