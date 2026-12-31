import io
import json
import threading

import boto3
from moto import mock_aws
from pypdf import PdfReader

from hubsign import core, mail

from .test_flow import fill, token


def sign_all(env, e, h=None):
    for i in range(2):
        d = env.client.get(f"/v1/envelopes/{e['id']}", headers=h or env.h).json()
        t = token(d["recipients"][i]["signing_url"])
        _, vals = fill(env, t)
        r = env.client.post(f"/sign-api/{t}/complete", json={"consent": True, "values": vals})
        assert r.status_code == 200, r.text


def evidence(env, eid):
    return env.client.get(f"/v1/envelopes/{eid}/evidence", headers=env.h).json()


def test_audit_log_shows_any_tampering(env):
    e = env.envelope().json()
    sign_all(env, e)
    x, db = evidence(env, e["id"]), env.app.state.db
    assert x["log_check"]["intact"] and x["log_check"]["unchained"] == 0
    assert "token" not in json.dumps(x) and e["recipients"][0]["signing_url"].rsplit("/", 1)[1] not in json.dumps(x)
    signed = next(v for v in x["events"] if v["type"] == "signed")
    assert x["envelope"]["doc_sha256"] in signed["detail"]
    # edit, then restore, then delete: each shows
    q = "UPDATE events SET ip=? WHERE envelope_id=? AND type='consent' AND actor='ann@example.com'"
    was = next(v["ip"] for v in x["events"] if v["type"] == "consent")
    db.x(q, ("6.6.6.6", e["id"]))
    assert not evidence(env, e["id"])["log_check"]["intact"]
    db.x(q, (was, e["id"]))
    assert evidence(env, e["id"])["log_check"]["intact"]
    db.x("DELETE FROM events WHERE envelope_id=? AND type='viewed'", (e["id"],))
    assert not evidence(env, e["id"])["log_check"]["intact"]


def test_events_from_before_the_chain_are_frozen_by_the_first_link(env):
    e = env.envelope().json()
    db = env.app.state.db
    db.x("UPDATE events SET hash=NULL, prev_hash=NULL WHERE envelope_id=?", (e["id"],))
    sign_all(env, e)
    c = evidence(env, e["id"])["log_check"]
    assert c["intact"] and c["unchained"] > 0
    db.x("UPDATE events SET actor='x' WHERE envelope_id=? AND type='created'", (e["id"],))
    assert not evidence(env, e["id"])["log_check"]["intact"]


def test_simultaneous_events_keep_one_chain(env):
    e = env.envelope().json()
    svc = env.app.state.svc
    ts = [threading.Thread(target=svc._event, args=(e["id"], "note", f"t{i}")) for i in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    x = evidence(env, e["id"])
    assert x["log_check"]["intact"] and sum(v["type"] == "note" for v in x["events"]) == 8


def live_env(make_env, monkeypatch, **kw):
    out = []
    monkeypatch.setattr(mail, "_deliver", lambda s, to, subj, text, html, rt, fn, att=None: out.append((to, subj, text, att or [])))  # fmt: skip
    env = make_env(mail_relay_url="https://relay.example", mail_relay_secret="x", **kw)
    env.h = env.make_key("admin", "live")
    return env, out


def test_live_signers_need_an_emailed_code(make_env, monkeypatch):
    env, out = live_env(make_env, monkeypatch, require_email_code=True)
    e = env.envelope(recipients=[
        {"name": "Ann", "email": "ann@example.com", "routing_order": 1},
        {"name": "Bob", "email": "bob@example.com", "routing_order": 2, "embedded": True},
        {"name": "Cc", "email": "cc@example.com", "role": "cc", "routing_order": 3},
    ]).json()  # fmt: skip
    q = "SELECT auth_method FROM recipients WHERE envelope_id=? ORDER BY idx"
    assert [r["auth_method"] for r in env.app.state.db.q(q, (e["id"],))] == ["email", "none", "none"]
    t = token(e["recipients"][0]["signing_url"])
    assert env.client.get(f"/sign-api/{t}").json()["state"] == "verify"
    assert env.client.post(f"/sign-api/{t}/complete", json={"consent": True, "values": {}}).status_code == 401
    assert env.client.post(f"/sign-api/{t}/auth/send").status_code == 200
    to, subj, text, _ = out[-1]
    assert to == "ann@example.com" and "code" in subj
    code = text.split("code is ")[1][:6]
    assert env.client.post(f"/sign-api/{t}/auth/verify", json={"code": code}).status_code == 200
    assert env.client.get(f"/sign-api/{t}").json()["state"] == "ready"


def test_signed_copy_is_emailed_only_when_the_envelope_carries_its_pdf(make_env, monkeypatch):
    env, out = live_env(make_env, monkeypatch)
    for attach in (True, False):
        out.clear()
        e = env.envelope(attach_pdf=attach).json()
        sign_all(env, e)
        done = [m for m in out if m[1].startswith("Completed")]
        assert {m[0] for m in done} == {"ann@example.com", "bob@example.com", "cc@example.com"}
        sealed = env.client.get(f"/v1/envelopes/{e['id']}/signed", headers=env.h).content
        for m in done:
            assert [a["content"] for a in m[3]] == ([sealed] if attach else [])


def test_completed_live_envelopes_reach_the_archive(make_env, monkeypatch):
    with mock_aws():
        c = boto3.client("s3", region_name="us-east-1", aws_access_key_id="k", aws_secret_access_key="s")
        kw = dict(archive_s3_bucket="arch", archive_s3_region="us-east-1", archive_s3_key_id="k", archive_s3_secret="s")
        env, _ = live_env(make_env, monkeypatch, **kw)
        svc, db = env.app.state.svc, env.app.state.db
        e = env.envelope().json()
        sign_all(env, e)
        svc.maintenance()  # no bucket yet: the failure is kept for the next sweep
        assert db.one("SELECT archived_at FROM envelopes WHERE id=?", (e["id"],))["archived_at"] is None
        assert env.client.get("/api/ready").status_code == 200
        db.x("UPDATE envelopes SET completed_at='2020' WHERE id=?", (e["id"],))
        assert env.client.get("/api/ready").status_code == 503
        c.create_bucket(Bucket="arch")
        svc.maintenance()
        assert env.client.get("/api/ready").status_code == 200
        get = lambda k: c.get_object(Bucket="arch", Key=f"{e['id']}/{k}")["Body"].read()  # noqa: E731
        assert get("signed.pdf") == env.client.get(f"/v1/envelopes/{e['id']}/signed", headers=env.h).content
        assert json.loads(get("evidence.json"))["log_check"]["intact"]


def test_the_senders_own_signer_skips_the_code_and_consent(make_env, monkeypatch):
    env, _ = live_env(make_env, monkeypatch, require_email_code=True, internal_domain="hjv.example")
    who = lambda *m: [{"name": f"P{i}", "email": x, "routing_order": i + 1} for i, x in enumerate(m)]  # noqa: E731
    e = env.envelope(recipients=who("dan@HJV.example", "eve@nothjv.example"), allow_reassign=True).json()
    q = "SELECT * FROM recipients WHERE envelope_id=? ORDER BY idx"
    dan, eve = env.app.state.db.q(q, (e["id"],))
    assert (dan["auth_method"], eve["auth_method"]) == ("none", "email")
    info, vals = fill(env, dan["token"])
    assert info["state"] == "ready" and info["internal"]
    r = env.client.post(f"/sign-api/{dan['token']}/complete", json={"consent": True, "values": vals})
    assert r.status_code == 200, r.text
    kinds = [v["type"] for v in evidence(env, e["id"])["events"]]
    assert "signed" in kinds and "consent" not in kinds
    # handing it to an outsider brings the code back
    e = env.envelope(recipients=who("dan@hjv.example", "bob@x.example"), allow_reassign=True).json()
    t = env.app.state.db.q(q, (e["id"],))[0]["token"]
    r = env.client.post(f"/sign-api/{t}/reassign", json={"name": "Out", "email": "out@x.example"})
    assert r.status_code == 200, r.text
    assert env.app.state.db.q(q, (e["id"],))[0]["auth_method"] == "email"


def typed(env, **kw):
    """Ann signs with a typed line, then it is Bob's turn. -> (envelope, Ann's token, Bob's token)"""
    f = lambda r, t, y: {"recipient": r, "type": t, "page": 1, "x": 0.1, "y": y, "label": f"{t}{r}"}  # noqa: E731
    e = env.envelope(fields=[f(0, "signature", 0.1), f(0, "text", 0.3), f(1, "signature", 0.5)], **kw).json()
    t = token(e["recipients"][0]["signing_url"])
    _, vals = fill(env, t)
    vals = {k: "SPEC480V" if v == "Director" else v for k, v in vals.items()}
    assert env.client.post(f"/sign-api/{t}/complete", json={"consent": True, "values": vals}).status_code == 200
    d = env.client.get(f"/v1/envelopes/{e['id']}", headers=env.h).json()
    return e, t, token(d["recipients"][1]["signing_url"])


def text_of(pdf):
    return "".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)


def test_the_last_signer_is_shown_what_the_first_one_entered(env):
    e, _, t2 = typed(env)
    assert "SPEC480V" in text_of(env.client.get(f"/sign-api/{t2}/document").content)
    fresh = env.envelope().json()
    orig = env.client.get(f"/v1/envelopes/{fresh['id']}/document", headers=env.h).content
    t = token(fresh["recipients"][0]["signing_url"])
    assert env.client.get(f"/sign-api/{t}/document").content == orig  # nobody signed yet: the file as sent


def test_an_entry_changed_after_signing_stops_the_document(env):
    e, t1, t2 = typed(env)
    db = env.app.state.db
    assert evidence(env, e["id"])["log_check"]["entries_intact"] is True
    assert db.x("UPDATE fields SET value='SPEC600V' WHERE value='SPEC480V'") == 1
    assert evidence(env, e["id"])["log_check"]["entries_intact"] is False
    _, vals = fill(env, t2)
    post = lambda t, v: env.client.post(f"/sign-api/{t}/complete", json={"consent": True, "values": v})  # noqa: E731
    assert post(t2, vals).status_code == 409
    db.x("UPDATE fields SET value='SPEC480V' WHERE value='SPEC600V'")
    assert post(t2, vals).json()["state"] == "completed"
    x = evidence(env, e["id"])["log_check"]
    assert x["intact"] and x["entries_intact"] is True


def test_signed_before_entries_were_logged_still_completes(env):
    e, _, t2 = typed(env)
    db = env.app.state.db
    db.x("UPDATE events SET detail='', hash=NULL, prev_hash=NULL WHERE envelope_id=?", (e["id"],))
    assert evidence(env, e["id"])["log_check"]["entries_intact"] is None
    _, vals = fill(env, t2)
    r = env.client.post(f"/sign-api/{t2}/complete", json={"consent": True, "values": vals})
    assert r.json()["state"] == "completed", r.text


def test_expiry_closes_the_offer_but_not_one_accepted_in_time(env, monkeypatch):
    e = env.envelope(expires_on="2030-01-31").json()
    assert e["expires_on"] == "2030-01-31"
    t = token(e["recipients"][0]["signing_url"])
    late, _, t2 = typed(env, expires_on="2030-01-31")
    today = lambda d: monkeypatch.setattr(core, "signing_date", lambda at=None: d)  # noqa: E731
    today("2030-01-31")
    info, vals = fill(env, t)
    assert info["state"] == "ready"  # the last day still counts
    today("2030-02-01")
    assert env.client.get(f"/sign-api/{t}").json()["state"] == "expired"
    r = env.client.post(f"/sign-api/{t}/complete", json={"consent": True, "values": vals})
    assert r.status_code == 409 and "expired" in r.text
    env.app.state.svc.maintenance()  # the sweep cancels it, so the sender's app hears of it
    d = env.client.get(f"/v1/envelopes/{e['id']}", headers=env.h).json()
    assert d["status"] == "voided" and env.client.get(f"/sign-api/{t}").json()["state"] == "expired"
    _, v2 = fill(env, t2)
    r = env.client.post(f"/sign-api/{t2}/complete", json={"consent": True, "values": v2})
    assert r.json()["state"] == "completed"


def test_giving_out_a_signers_link_is_logged(env):
    e = env.envelope().json()
    link = lambda who: env.client.post(  # noqa: E731
        f"/v1/envelopes/{e['id']}/link", json={"email": who, "by": "Randal (randal@hjv.example)"}, headers=env.h
    )
    assert link("ANN@example.com").json()["signing_url"] == e["recipients"][0]["signing_url"]
    assert link("bob@example.com").status_code == 409  # not his turn: no link to give
    got = [v for v in evidence(env, e["id"])["events"] if v["type"] == "link_given"]
    assert [v["actor"] for v in got] == ["Randal (randal@hjv.example)"] and "ann@example.com" in got[0]["detail"]


def test_cancelled_while_the_signer_presses_finish(env, monkeypatch):
    e = env.envelope().json()
    t = token(e["recipients"][0]["signing_url"])
    _, vals = fill(env, t)
    svc = env.app.state.svc
    real = svc.state
    monkeypatch.setattr(svc, "state", lambda r, x: (real(r, x), svc.db.x("UPDATE envelopes SET status='voided' WHERE id=?", (e["id"],)))[0])  # fmt: skip
    assert env.client.post(f"/sign-api/{t}/complete", json={"consent": True, "values": vals}).status_code == 409
    d = env.client.get(f"/v1/envelopes/{e['id']}", headers=env.h).json()
    assert d["status"] == "voided" and d["recipients"][0]["signed_at"] is None
