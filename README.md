# urirun-connector-journal — `journal://`

Runtime observation driven by the URI **trace**, not by memory. Logs every URI-process as
`{uri, ok, EFFECT (verified outcome), provenance (_meta), latency}` — the point being that
`ok:true` ("the command was dispatched") is **not** the same as `effect` ("the outcome was
achieved"). Anomalies in that gap become refactor findings.

## Routes

| URI | What it does |
|-----|--------------|
| `journal://host/uri/command/log` | Record one URI-process execution (ok vs effect + provenance). |
| `journal://host/ticket/query/analyze` | Analyse a ticket's trace → anomalies: `ok_no_effect` (runtime lies), `blind_loop` (≥3× no effect), `runtime_error`, `slow` → refactor findings with routes. |
| `journal://host/query/trace` | Raw URI-process trace for a ticket. |
| `journal://host/refactor/command/reap` | Turn journal findings into `[REFACTOR]` tickets (observe → refactor). |
| `journal://host/evolution/query/reflect` | System-wide reflection over the URI trace → `[EWOLUCJA]` improvement tickets. |

## Why

The registry says what *can* run; the journal says what *actually happened* and whether it
had an effect. That makes runtime improvement **data-driven**: anomalies (not hunches) drive
the next refactor. Store: JSONL per-ticket under `~/.urirun/host-dashboard/journal/`.

## Usage

```python
from urirun_connector_journal import core as journal
# wrap a call so it is logged with a verify() that decides EFFECT
journal.call(uri, payload, ticket="IFURI-042", verify=lambda r: bool(r.get("found")))
# analyse the accumulated trace
report = journal.host_ticket_query_analyze(ticket="IFURI-042")
```

## Tests

```bash
python -m pytest tests/ -q
```
