from urirun_connector_journal import core

def test_bindings():
    b = core.urirun_bindings()["bindings"]
    assert any("host/ticket/query/analyze" in k for k in b)

def test_ok_no_effect_detected(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "_DIR", tmp_path)
    core.record("kvm://x/task/command/run", {}, {"ok": True}, ticket="T", effect=False)
    core.record("kvm://x/task/command/run", {}, {"ok": True}, ticket="T", effect=False)
    core.record("kvm://x/task/command/run", {}, {"ok": True}, ticket="T", effect=False)
    a = core.analyze("T")
    assert a["stats"]["ok_no_effect"] == 3
    assert any(f["pattern"] == "runtime-lies-ok" for f in a["findings"])
    assert any(an["kind"] == "blind_loop" for an in a["anomalies"])

def test_effect_verified_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "_DIR", tmp_path)
    core.record("kvm://x/abs/command/click", {}, {"ok": True, "_meta": {"ranOn": "lenovo"}}, ticket="T2", effect=True)
    a = core.analyze("T2")
    assert a["stats"]["effect_verified"] == 1 and not a["findings"]


def test_unwrap_value_preserves_provenance():
    # Runtime envelope carries _meta as a sibling of value; unwrapping to the
    # handler value must NOT drop it, else journal falsely reports no-provenance.
    envelope = {"type": "function", "ref": "h",
                "value": {"ok": True, "action": "x"},
                "_meta": {"module": "m", "version": "1.0", "ranOn": "lenovo", "source": "git+u"}}
    res = core._unwrap_value(envelope)
    assert res["ok"] is True and res["action"] == "x"
    assert res["_meta"]["ranOn"] == "lenovo"


def test_no_provenance_not_flagged_when_meta_present(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "_DIR", tmp_path)
    env = {"value": {"ok": True}, "_meta": {"module": "m", "version": "1.0", "ranOn": "lenovo"}}
    for _ in range(3):
        core.record("kvm://x/query/info", {}, core._unwrap_value(env), ticket="P", effect=True)
    a = core.analyze("P")
    assert not any(f["pattern"] == "no-provenance" for f in a["findings"])
    assert not any(an["kind"] == "no_provenance" for an in a["anomalies"])
