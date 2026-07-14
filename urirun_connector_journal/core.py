# Author: Tom Sapletta · Part of the ifURI solution.
"""urirun-connector-journal — MASZYNOWA obserwacja runtime: log każdego URI-procesu + analiza anomalii.

Cel: kontrolować co robi urirun runtime. Nie „ok:true" (komenda poszła) — ale EFEKT (osiągnięto skutek)
i PROWIENIENCJA (co/gdzie realnie wykonało). Każde wywołanie URI-procesu → wpis {uri, ok, effect,
_meta, latencja}. Analiza wykrywa: ok-bez-efektu (runtime kłamie), blind-loop, powtarzalny błąd → i
zamienia je w REFACTOR-findingi. Wtedy poprawianie runtime jest sterowane śladem, nie pamięcią.

Zbudowane wg URI_NATIVE checklist: lazy, koperta nie rzuca, log to JSONL per-ticket.
"""
from __future__ import annotations

import json
import os
import time
import urllib.request
from pathlib import Path
from typing import Any

import urirun

CONNECTOR_ID = "journal"
conn = urirun.connector(CONNECTOR_ID, scheme="journal")

_DIR = Path(os.environ.get("URIRUN_JOURNAL_DIR") or "~/.urirun/host-dashboard/journal").expanduser()
_LOOP_WORDS = ("overview", "chybione", "no_executor", "timeout", "not found", "refused")


def _ok(**kw: Any) -> dict[str, Any]:
    return urirun.ok(connector=CONNECTOR_ID, **kw)


def _fail(msg: str, action: str, **extra: Any) -> dict[str, Any]:
    return urirun.fail(msg, connector=CONNECTOR_ID, action=action, **extra)


def _store(ticket: str) -> Path:
    _DIR.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in (ticket or "adhoc"))
    return _DIR / f"{safe}.jsonl"


def _unwrap_value(res: Any) -> Any:
    """Rozpakuj kopertę runtime do wartości handlera, ale ZACHOWAJ prowieniencję.

    Runtime stampuje `_meta` jako brata `value` w kopercie ({type, ref, value, _meta}).
    Naiwne `res["value"]` gubiło `_meta` → journal nigdy nie widział prowieniencji i
    fałszywie zgłaszał finding `no-provenance`. Przenieś `_meta` z koperty do wnętrza."""
    if not (isinstance(res, dict) and "value" in res):
        return res
    inner = res["value"]
    meta = res.get("_meta")
    if meta and isinstance(inner, dict) and "_meta" not in inner:
        return {**inner, "_meta": meta}
    return inner


def record(uri: str, payload: dict | None, result: dict | None, ticket: str = "",
           effect: bool | None = None, latency_ms: int | None = None, note: str = "", ts: float | None = None) -> dict:
    """Zapisz JEDEN URI-proces: ok (koperta) vs effect (zweryfikowany skutek) + prowieniencja (_meta)."""
    res = result or {}
    meta = res.get("_meta") or {}
    event = {"ts": ts, "ticket": ticket, "uri": uri,
             "payload": json.dumps(payload or {}, ensure_ascii=False)[:200],
             "ok": bool(res.get("ok")) if isinstance(res, dict) and "ok" in res else None,
             "effect": effect,  # None=niezweryfikowany; sedno: ok != effect
             "error": (res.get("error") if isinstance(res, dict) else None),
             "prov": {k: meta.get(k) for k in ("module", "version", "ranOn", "source") if k in meta} or None,
             "latency_ms": latency_ms, "note": note}
    try:
        with _store(ticket).open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001
        pass
    return event


def call(uri: str, payload: dict | None = None, ticket: str = "", node_url: str = "",
         verify: Any = None, timeout: float = 60.0) -> dict:
    """Wywołaj URI-proces na node I zaloguj (ok+latencja+prowieniencja). verify(result)->bool ustala EFEKT.
    To jest owijka, której używają ja i driver Gemini — dzięki niej KAŻDE wywołanie trafia do journala."""
    url = (node_url or os.environ.get("URIRUN_JOURNAL_NODE_URL") or "http://192.168.188.201:8765") + "/run"
    body = json.dumps({"uri": uri, "payload": payload or {}}).encode()
    t0 = time.time()
    try:
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read().decode())
            res = d.get("result") or d
            res = _unwrap_value(res)
    except Exception as exc:  # noqa: BLE001
        res = {"ok": False, "error": str(exc)[:150]}
    lat = int((time.time() - t0) * 1000)
    effect = None
    if callable(verify):
        try:
            effect = bool(verify(res))
        except Exception:  # noqa: BLE001
            effect = None
    record(uri, payload, res, ticket=ticket, effect=effect, latency_ms=lat)
    return res


def _read(ticket: str) -> list[dict]:
    p = _store(ticket)
    if not p.is_file():
        return []
    out = []
    for ln in p.read_text(errors="replace").splitlines():
        try:
            out.append(json.loads(ln))
        except Exception:  # noqa: BLE001
            pass
    return out


def analyze(ticket: str = "") -> dict[str, Any]:
    """Analiza śladu URI-procesów → anomalie runtime + refactor-findingi (sterowanie poprawą danymi)."""
    ev = _read(ticket)
    if not ev:
        return {"ticket": ticket, "events": 0, "anomalies": [], "findings": []}
    anomalies, findings = [], []
    # 1. ok-bez-efektu: runtime zwrócił ok:true ale zweryfikowany efekt=false → KŁAMIE
    lied = [e for e in ev if e.get("ok") is True and e.get("effect") is False]
    for e in lied:
        anomalies.append({"kind": "ok_no_effect", "uri": e["uri"], "why": "ok:true ale efekt niezrealizowany"})
    if lied:
        findings.append({"severity": "high", "pattern": "runtime-lies-ok",
                         "routes": sorted({e["uri"] for e in lied}),
                         "refactor": "trasa powinna zwracać ok dopiero po weryfikacji efektu (lub effect-flag)"})
    # 2. blind-loop: ta sama trasa ≥3× bez potwierdzonego efektu
    from collections import Counter
    fam = Counter(e["uri"] for e in ev if e.get("effect") is not True)
    for uri, n in fam.items():
        if n >= 3:
            anomalies.append({"kind": "blind_loop", "uri": uri, "count": n})
            findings.append({"severity": "medium", "pattern": "blind-loop",
                             "routes": [uri], "refactor": f"{n}× bez efektu — brak postcondition/verify na tej trasie"})
    # 3. błędy runtime (ok:false) + latencja
    errs = [e for e in ev if e.get("ok") is False]
    for e in errs:
        anomalies.append({"kind": "runtime_error", "uri": e["uri"], "error": e.get("error")})
    slow = [e for e in ev if (e.get("latency_ms") or 0) > 5000]
    for e in slow:
        anomalies.append({"kind": "slow", "uri": e["uri"], "latency_ms": e.get("latency_ms")})
    # 4. luka prowieniencji: runtime nie emituje _meta → nie wiemy CO/GDZIE wykonało
    have_prov = sum(1 for e in ev if e.get("prov"))
    if len(ev) >= 3 and have_prov == 0:
        anomalies.append({"kind": "no_provenance", "why": "żadne wywołanie nie niesie _meta"})
        findings.append({"severity": "medium", "pattern": "no-provenance", "routes": [],
                         "refactor": "node nie emituje prowieniencji (_meta) — włącz provenance-envelope, by ślad "
                         "mówił CO/GDZIE/wersja realnie wykonało (URIRUN_NO_PROVENANCE wyłączony)"})
    unverified = sum(1 for e in ev if e.get("effect") is None and e.get("uri", "").endswith(("command/run", "command/click")))
    stats = {"events": len(ev), "ok": sum(1 for e in ev if e.get("ok")),
             "effect_verified": sum(1 for e in ev if e.get("effect") is True),
             "ok_no_effect": len(lied), "errors": len(errs), "unverified_mutations": unverified}
    return {"ticket": ticket, "stats": stats, "anomalies": anomalies, "findings": findings}


def _all_traces() -> list[dict]:
    """Cały ślad URI-procesów systemu (wszystkie tickety + adhoc)."""
    ev = []
    if _DIR.is_dir():
        for p in _DIR.glob("*.jsonl"):
            for ln in p.read_text(errors="replace").splitlines():
                try:
                    ev.append(json.loads(ln))
                except Exception:  # noqa: BLE001
                    pass
    return ev


# refleksja: wzorzec anomalii → DLACZEGO nieoptymalne + JAKI lepszy kod
_REFLECTION = {
    "runtime-lies-ok": ("trasa zwraca ok:true bez potwierdzenia skutku → agent działa na fałszywej przesłance",
                        "dodaj POSTCONDITION-verify w samej trasie (capture-diff / element-check) i zwracaj effect-flag; ok dopiero po weryfikacji"),
    "blind-loop": ("ta sama trasa powtarzana bez efektu → marnuje cykle, nie zbiega",
                   "circuit-breaker po K próbach + strategia fallback z route_health zamiast powtarzania tej samej"),
    "no-provenance": ("brak _meta → nie wiadomo CO/GDZIE realnie wykonało, nie da się zweryfikować",
                      "włącz provenance-envelope na node (URIRUN_NO_PROVENANCE off), by ślad niósł module/version/ranOn"),
    "slow": ("latencja trasy >5s → wąskie gardło reakcji",
             "cache/warm-device/batch lub async; zmierz i utnij najdroższy krok (np. verify programowy zamiast vision)"),
}


def _code_quality_reflections(project: str, threshold: int = 16, limit: int = 12) -> list[dict]:
    """Źródło JAKOŚCI KODU: radon CC > threshold → refleksja (trudny kod → lepszy kod).
    Samodoskonalenie nie tylko z runtime-anomalii, ale i ze złożoności kodu."""
    try:
        from radon.complexity import cc_visit
    except ImportError:
        return []
    import glob
    proj = project or os.path.expanduser("~/github/if-uri")
    root = os.path.join(proj, "urirun/adapters/python/urirun")
    offenders = []
    for f in glob.glob(root + "/**/*.py", recursive=True):
        try:
            for b in cc_visit(open(f, encoding="utf-8").read()):
                if b.complexity > threshold:
                    offenders.append((os.path.relpath(f, proj) + ":" + b.name, b.complexity))
        except Exception:  # noqa: BLE001
            pass
    if not offenders:
        return []
    offenders.sort(key=lambda x: -x[1])
    top = offenders[:limit]
    return [{"pattern": "high-cc", "count": len(offenders),
             "routes": [f"{n} (CC={c})" for n, c in top],
             "why_suboptimal": f"{len(offenders)} funkcji CC>{threshold} — trudne do zrozumienia/testowania/utrzymania",
             "proposed_better_code": "wydziel helpery / dispatch-table; jedna odpowiedzialność per funkcja; CC<=15"}]


def evolve(project: str = "") -> dict[str, Any]:
    """PĘTLA SAMODOSKONALENIA: refleksja nad śladem URI-procesów (anomalie runtime) ORAZ jakością kodu
    (radon CC) → dla każdego wzorca REFLEKSJA (dlaczego złe + lepszy kod) → ticket EWOLUCJI (widoczny) + mind."""
    import shutil
    import subprocess
    from collections import Counter
    ev = _all_traces()
    if not ev:
        return {"reflections": [], "created": []}
    # zlicz wzorce anomalii SYSTEM-WIDE
    pat = Counter()
    routes: dict[str, set] = {}
    for e in ev:
        if e.get("ok") is True and e.get("effect") is False:
            pat["runtime-lies-ok"] += 1; routes.setdefault("runtime-lies-ok", set()).add(e.get("uri"))
        if (e.get("latency_ms") or 0) > 5000:
            pat["slow"] += 1; routes.setdefault("slow", set()).add(e.get("uri"))
    fam = Counter(e.get("uri") for e in ev if e.get("effect") is not True)
    if any(n >= 3 for n in fam.values()):
        pat["blind-loop"] += sum(1 for n in fam.values() if n >= 3)
        routes["blind-loop"] = {u for u, n in fam.items() if n >= 3}
    if len(ev) >= 3 and not any(e.get("prov") for e in ev):
        pat["no-provenance"] += 1
    reflections = []
    for p, count in pat.items():
        why, better = _REFLECTION.get(p, ("nieoptymalny wzorzec", "refaktor trasy"))
        reflections.append({"pattern": p, "count": count, "routes": sorted(routes.get(p, []))[:4],
                            "why_suboptimal": why, "proposed_better_code": better})
    # utwórz tickety EWOLUCJI (idempotentnie, label evolve:pattern)
    pf = shutil.which("planfile") or os.path.expanduser("~/github/if-uri/venv/bin/planfile")
    proj = project or os.path.expanduser("~/github/if-uri")
    have = set()
    try:
        cp = subprocess.run([pf, "ticket", "list", "--format", "json"], capture_output=True, text=True, timeout=15, cwd=proj)
        have = {l for t in json.loads(cp.stdout[cp.stdout.index("["):cp.stdout.rindex("]") + 1])
                if t.get("status") not in ("done", "closed", "cancelled") for l in (t.get("labels") or [])}
    except Exception:  # noqa: BLE001
        pass
    created = []
    for r in reflections:
        label = f"evolve:{r['pattern']}"
        if label in have:
            created.append({"pattern": r["pattern"], "already": True}); continue
        name = f"[EWOLUCJA] {r['pattern']} (x{r['count']}): {r['proposed_better_code'][:45]}"[:80]
        desc = (f"REFLEKSJA nad śladem URI ({r['count']} wystąpień na {r['routes']}): {r['why_suboptimal']}. "
                f"LEPSZY KOD: {r['proposed_better_code']}. Zaimplementuj + zweryfikuj że anomalia znika w journalu.")
        try:
            subprocess.run([pf, "ticket", "create", name, "-p", "normal", "--source", "self-evolution",
                            "-l", "evolution", "-l", "reflection", "-l", label, "-d", desc],
                           capture_output=True, text=True, timeout=20, cwd=proj)
            created.append({"pattern": r["pattern"], "label": label})
        except Exception:  # noqa: BLE001
            pass
        try:  # ucz mind
            from urirun_mind import antipatterns
            antipatterns.add({"id": f"evolve:{r['pattern']}", "trigger": {"intent": r["pattern"]},
                              "avoid": r["routes"], "prefer": [r["proposed_better_code"][:60]]})
        except Exception:  # noqa: BLE001
            pass
    return {"reflections": reflections, "created": created, "events_analyzed": len(ev)}


@conn.handler("host/evolution/query/reflect", isolated=True,
              meta={"label": "Pętla samodoskonalenia: refleksja nad śladem URI → tickety ewolucji (lepszy kod)"})
def evolution_query_reflect(project: str = "") -> dict[str, Any]:
    try:
        return _ok(action="evolve", **evolve(project))
    except Exception as exc:  # noqa: BLE001
        return _fail(f"{type(exc).__name__}: {exc}", "evolve")


def reap_refactor(project: str = "", ticket: str = "") -> dict[str, Any]:
    """Domknięcie pętli: z findingów journala UTWÓRZ refactor-tickety (idempotentnie po label refactor:<pattern>).
    Obserwuj→refactor bez człowieka. Tworzenie ticketu jest odwracalne (safe)."""
    import shutil
    import subprocess
    a = analyze(ticket)
    pf = shutil.which("planfile") or os.path.expanduser("~/github/if-uri/venv/bin/planfile")
    proj = project or os.path.expanduser("~/github/if-uri")
    if not a["findings"]:
        return {**a, "created": []}
    try:
        cp = subprocess.run([pf, "ticket", "list", "--format", "json"], capture_output=True, text=True, timeout=15, cwd=proj)
        have = {l for t in json.loads(cp.stdout[cp.stdout.index("["):cp.stdout.rindex("]") + 1])
                if t.get("status") not in ("done", "closed", "cancelled") for l in (t.get("labels") or [])}
    except Exception:  # noqa: BLE001
        have = set()
    created = []
    for f in a["findings"]:
        label = f"refactor:{f['pattern']}"
        if label in have:
            created.append({"pattern": f["pattern"], "already": True}); continue
        routes = ", ".join(f.get("routes") or []) or "(runtime)"
        name = f"[REFACTOR] {f['pattern']}: {routes}"[:80]
        desc = f"Journal wykrył ({f['severity']}) na {ticket or 'runtime'}: {f['refactor']} | trasy: {routes}"
        try:
            subprocess.run([pf, "ticket", "create", name, "-p", "normal" if f["severity"] != "high" else "high",
                            "--source", "journal-refactor", "-l", "refactor", "-l", label, "-l", "runtime",
                            "-d", desc], capture_output=True, text=True, timeout=20, cwd=proj)
            created.append({"pattern": f["pattern"], "label": label})
        except Exception:  # noqa: BLE001
            pass
    return {**a, "created": created}


@conn.handler("host/refactor/command/reap", isolated=True, meta={"label": "Utwórz refactor-tickety z findingów journala (obserwuj→refactor)"})
def refactor_command_reap(project: str = "", ticket: str = "") -> dict[str, Any]:
    return _ok(action="reap-refactor", **reap_refactor(project, ticket))


@conn.handler("host/uri/command/log", isolated=True, meta={"label": "Zaloguj wykonanie URI-procesu (ok vs efekt + prowieniencja)"})
def uri_command_log(uri: str = "", payload: dict | None = None, result: dict | None = None,
                    ticket: str = "", effect: bool | None = None, latency_ms: int | None = None) -> dict[str, Any]:
    if not uri:
        return _fail("uri wymagane", "log")
    return _ok(action="log", event=record(uri, payload, result, ticket, effect, latency_ms))


@conn.handler("host/ticket/query/analyze", isolated=False, meta={"label": "Analiza śladu URI-procesów: anomalie runtime + refactor-findingi"})
def ticket_query_analyze(ticket: str = "") -> dict[str, Any]:
    return _ok(action="analyze", **analyze(ticket))


@conn.handler("host/query/trace", isolated=False, meta={"label": "Surowy ślad URI-procesów ticketu"})
def query_trace(ticket: str = "") -> dict[str, Any]:
    return _ok(action="trace", ticket=ticket, events=_read(ticket))


def urirun_bindings() -> dict[str, Any]:
    return conn.bindings()
