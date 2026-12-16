"""SIEM 전달: 형식(RFC 5424·CEF), 가리기, 위치·재시도·경보(가짜 수신 서버).

형식 시험은 데이터베이스 없이 돌고, 전달 시험은 MINT_TEST_DATABASE_URL이 없으면 건너뛴다.
"""

import json
import socket
import socketserver
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from uuid import uuid4

import pytest
from ctl_fixtures import INSTANCE

from mint_litellm.control import siem
from mint_litellm.control.errors import ControlError

LOOPBACK = "127.0" + ".0.1"  # 주소 이름 조회 지연을 피한다
KEY = "AKIA" + "ABCDEFGHIJKLMNOP"  # 클라우드 접근 키 모양(시험용 가짜 값)


def decision_row(**over):
    row = {
        "event_id": uuid4(),
        "inserted_at": datetime(1999, 12, 31, 23, 59, 59, 123456, tzinfo=UTC),
        "kind": "decision_evaluated",
        "source_key": "call:x:1:decision_evaluated",
        "actor": None,
        "subject": {"principal_type": "user", "principal_id": "alice", "org_id": "acme"},
        "payload": {
            "v": 2,
            "enforced_action": "block",
            "resolved_server_id": "docs",
            "tool": "read",
            "outcome": "blocked",
            "policy_ids": ["P1", "P2"],
            "selected_approval_id": "ap-1",
            "stop": {"status": "stop", "reason_code": "APPROVAL_ABSENT", "detail": "비밀 값"},
            "arguments": {"password": "hunter2"},
        },
        "seal_seq": 7,
    }
    row.update(over)
    return row


# --- 형식 ---------------------------------------------------------------------------------------


def test_record_carries_operator_labels_and_no_arguments_or_detail():
    rec = siem.build_record(decision_row(), INSTANCE)
    assert rec["reason_code"] == "APPROVAL_ABSENT" and rec["reason"] == "승인 없음"
    assert rec["outcome_label"] == "정책 차단" and rec["policy_ids"] == ["P1", "P2"]
    assert rec["approval_id"] == "ap-1" and rec["principal_id"] == "alice"
    text = json.dumps(rec, ensure_ascii=False)
    assert "hunter2" not in text and "비밀 값" not in text and "arguments" not in text


def test_strings_are_masked_and_control_characters_removed():
    payload = {"v": 2, "tool": f"x {KEY}\nline", "enforced_action": "allow"}
    rec = siem.build_record(decision_row(payload=payload), INSTANCE)
    assert KEY not in json.dumps(rec) and "[MASKED:cloud_access_key]" in rec["tool"]
    assert "\n" not in rec["tool"]


def test_control_events_forward_only_identifier_fields():
    rec = siem.build_record(
        {
            "event_id": uuid4(),
            "inserted_at": datetime(1999, 1, 2, tzinfo=UTC),
            "kind": "operator_added",
            "source_key": "operator:boss:1:operator_added",
            "actor": "root",
            "subject": None,
            "seal_seq": 3,
            "payload": {"role": "admin", "name": "boss", "token": "tok-secret", "note": "메모"},
        },
        INSTANCE,
    )
    assert rec["category"] == "admin" and rec["entity_id"] == "boss" and rec["role"] == "admin"
    assert "tok-secret" not in json.dumps(rec) and "메모" not in json.dumps(rec)


def test_alert_event_carries_kind_and_severity():
    rec = siem.build_record(
        {
            "event_id": uuid4(),
            "inserted_at": datetime(1999, 1, 2, tzinfo=UTC),
            "kind": "alert_opened",
            "source_key": "alert:a1:0:alert_opened",
            "actor": "mint-worker",
            "subject": None,
            "seal_seq": 4,
            "payload": {"kind": "call_spike", "severity": "high"},
        },
        INSTANCE,
    )
    assert (rec["alert_kind"], rec["alert_severity"], rec["severity"]) == ("call_spike", "high", 3)


def test_rfc5424_golden_with_structured_data_escaping():
    rec = {
        "event_id": "e1",
        "time": "1999-12-31T23:59:59.123456Z",
        "instance": "i1",
        "kind": "decision_evaluated",
        "severity": 4,
        "summary": "요약",
        "server": 'a]b"c\\d',
        "tool": "t",
    }
    assert (
        siem.syslog_message(rec, "host 1")
        == (
            "<108>1 1999-12-31T23:59:59.123456Z host_1 mint-litellm - decision_evaluated "
            '[mint@32473 event_id="e1" instance="i1" kind="decision_evaluated" '
            'server="a\\]b\\"c\\\\d" tool="t"] ﻿요약'
        ).encode()
    )


def test_cef_golden_escapes_header_and_extension():
    rec = {
        "event_id": "e1",
        "time": "1999-12-31T23:59:59.123456Z",
        "instance": "i1",
        "kind": "k",
        "label": "a|b\\c",
        "severity": 3,
        "summary": "x=y\nz",
        "server": "s",
        "policy_ids": ["P1", "P2"],
    }
    assert siem.cef_line(rec) == (
        f"CEF:0|MINT|MINT for LiteLLM|{siem.__version__}|k|a\\|b\\\\c|8|rt=946684799123"
        " externalId=e1 cs1Label=server cs1=s cs3Label=policyIds cs3=P1,P2"
        " cs6Label=instance cs6=i1 msg=x\\=y\\nz"
    )


def test_bodies_for_http_targets():
    rec = siem.build_record(decision_row(), INSTANCE)
    hec = json.loads(siem.hec_body([rec], "h", {"index": "main"}))
    assert hec["event"]["event_id"] == rec["event_id"] and hec["index"] == "main"
    lines = siem.elastic_body([rec], {}).decode().splitlines()
    assert json.loads(lines[0])["create"]["_id"] == rec["event_id"]
    assert json.loads(lines[1])["@timestamp"] == rec["time"]
    log = json.loads(siem.otlp_body([rec]))["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    assert log["severityText"] == "WARN" and log["body"]["stringValue"] == rec["summary"]


def test_endpoint_defaults_and_validation():
    assert siem.normalize_endpoint("hec", "https://s.test:8088") == (
        "https://s.test:8088/services/collector/event"
    )
    assert siem.normalize_endpoint("elastic", "https://e.test/").endswith("/_bulk")
    assert siem.normalize_endpoint("otlp", "https://o.test").endswith("/v1/logs")
    assert siem.display_endpoint("https://s.test:8088/services?token=x") == "https://s.test:8088"
    for kind, bad in (
        ("syslog", "https://s.test"),
        ("hec", "tcp://s.test:1"),
        ("hec", "https://user:pw@s.test"),
    ):
        with pytest.raises(siem.ControlError):
            siem.normalize_endpoint(kind, bad)


def test_backoff_doubles_up_to_a_cap():
    assert [siem.backoff_seconds(n) for n in (1, 2, 3, 20)] == [5, 10, 20, 600]


# --- 가짜 수신 서버 -----------------------------------------------------------------------------


class Collector(ThreadingHTTPServer):
    def __init__(self, status=200, body=b"{}", *, tls=None):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                size = int(self.headers.get("Content-Length", 0))
                self.server.requests.append((dict(self.headers), self.rfile.read(size)))
                self.send_response(self.server.status)
                self.send_header("Content-Length", str(len(self.server.reply)))
                self.end_headers()
                self.wfile.write(self.server.reply)

            def log_message(self, *args):
                pass

        super().__init__((LOOPBACK, 0), Handler)
        if tls:
            self.socket = tls.wrap_socket(self.socket, server_side=True)
        self.requests, self.status, self.reply = [], status, body
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://{LOOPBACK}:{self.server_address[1]}"

    def ids(self):
        out = []
        for _, body in self.requests:
            out += [json.loads(line)["event"]["event_id"] for line in body.decode().splitlines()]
        return out

    def stop(self):
        self.shutdown()
        self.server_close()


@pytest.fixture
def collector():
    server = Collector()
    yield server
    server.stop()


psycopg = pytest.importorskip("psycopg")

from mint_litellm.control import seal  # noqa: E402
from mint_litellm.control.db.connection import fetchall, fetchone  # noqa: E402


@pytest.fixture
def admin(fresh_db):
    with psycopg.connect(fresh_db, autocommit=True) as conn:
        yield conn


def add_events(conn, n, start=0):
    for i in range(start, start + n):
        conn.execute(
            "INSERT INTO mint.events (event_id, instance_id, inserted_at, kind, source_key, actor,"
            " payload)"
            " VALUES (gen_random_uuid(), %s, now() - interval '1 minute', 'server_approved', %s,"
            " 'root', %s)",
            (INSTANCE, f"server:s{i}:1:server_approved", json.dumps({"server_id": f"s{i}"})),
        )
    seal.seal_once(conn, INSTANCE)


def target(conn, name="t1", kind="hec", endpoint="", secret_ref=None, from_start=True, **opt):
    siem.add(
        conn,
        INSTANCE,
        name=name,
        kind=kind,
        endpoint=endpoint,
        secret_ref=secret_ref,
        options=opt,
        from_start=from_start,
        created_by="root",
    )


def job(conn, minutes=15):
    return SimpleNamespace(
        conn=conn,
        instance_id=INSTANCE,
        checkpoint=lambda: None,
        settings=SimpleNamespace(siem_alert_minutes=minutes),
    )


def row(conn, name="t1"):
    return fetchone(conn, "SELECT * FROM mint.siem_targets WHERE name = %s", (name,))


def release(conn, name="t1"):
    conn.execute("UPDATE mint.siem_targets SET next_attempt_at = NULL WHERE name = %s", (name,))


def test_delivers_in_order_with_token_and_moves_the_cursor(admin, collector):
    add_events(admin, 3)
    target(admin, endpoint=collector.url, secret_ref="env:MINT_SIEM_T_TOKEN")
    env = {"MINT_SIEM_T_TOKEN": "tok-1"}
    siem.run(job(admin), env)
    headers, _ = collector.requests[0]
    assert headers["Authorization"] == "Splunk tok-1"
    assert len(collector.ids()) == 3
    t = row(admin)
    assert (t["cursor_seq"], t["sent_total"], t["last_error"], t["failing_since"]) == (
        3,
        3,
        None,
        None,
    )
    assert t["last_delivered_at"] is not None
    siem.run(job(admin), env)  # 새 사건이 없으면 보내지 않는다
    assert len(collector.requests) == 1
    add_events(admin, 1, start=3)
    siem.run(job(admin), env)
    assert len(collector.ids()) == 4 and row(admin)["cursor_seq"] == 4


def test_a_new_target_starts_after_the_existing_events(admin, collector):
    add_events(admin, 2)
    target(admin, endpoint=collector.url, from_start=False)
    siem.run(job(admin), {})
    assert collector.requests == []
    add_events(admin, 1, start=2)
    siem.run(job(admin), {})
    assert len(collector.ids()) == 1


def test_batches_are_bounded(admin, collector, monkeypatch):
    monkeypatch.setattr(siem, "BATCH", 2)
    add_events(admin, 5)
    target(admin, endpoint=collector.url)
    siem.run(job(admin), {})
    assert [len(b.decode().splitlines()) for _, b in collector.requests] == [2, 2, 1]
    assert row(admin)["cursor_seq"] == 5


def test_failure_keeps_the_cursor_backs_off_then_redelivers_at_least_once(admin, collector):
    add_events(admin, 2)
    target(admin, endpoint=collector.url)
    collector.status = 503  # 받은 뒤 오류로 답한다: 수신 쪽은 사건을 이미 가졌다
    siem.run(job(admin), {})
    t = row(admin)
    assert (t["cursor_seq"], t["last_error"], t["consecutive_failures"]) == (0, "http_503", 1)
    assert t["failing_since"] is not None and t["next_attempt_at"] is not None
    siem.run(job(admin), {})  # 백오프 중에는 다시 보내지 않는다
    assert len(collector.requests) == 1
    collector.status = 200
    release(admin)
    siem.run(job(admin), {})
    ids = collector.ids()
    assert len(ids) == 4 and len(set(ids)) == 2  # 같은 사건이 다시 간다(중복 제거는 수신 쪽)
    t = row(admin)
    assert (t["cursor_seq"], t["consecutive_failures"], t["failing_since"]) == (2, 0, None)
    assert t["failed_total"] == 2


def test_long_failure_opens_one_alert_and_recovery_closes_it(admin, collector):
    add_events(admin, 1)
    target(admin, endpoint=collector.url)
    collector.status = 500
    for _ in range(3):
        release(admin)
        siem.run(job(admin, minutes=0), {})
    opened = fetchall(admin, "SELECT * FROM mint.alerts WHERE kind = 'siem_forward_failing'")
    assert len(opened) == 1 and opened[0]["count"] == 1  # 되풀이해도 한 건, 횟수도 그대로
    assert opened[0]["subject"]["target"] == "t1"
    collector.status = 200
    release(admin)
    siem.run(job(admin, minutes=0), {})
    alert = fetchone(admin, "SELECT status FROM mint.alerts WHERE kind = 'siem_forward_failing'")
    assert alert["status"] == "resolved"


def test_no_alert_before_the_threshold(admin, collector):
    add_events(admin, 1)
    target(admin, endpoint=collector.url)
    collector.status = 500
    siem.run(job(admin, minutes=15), {})
    assert fetchall(admin, "SELECT 1 FROM mint.alerts WHERE kind = 'siem_forward_failing'") == []


def test_missing_secret_fails_without_sending(admin, collector):
    add_events(admin, 1)
    target(admin, endpoint=collector.url, secret_ref="env:MINT_SIEM_NOPE")
    siem.run(job(admin), {})
    assert row(admin)["last_error"] == "secret_missing" and collector.requests == []


def test_elastic_item_failure_is_a_failure_but_duplicates_are_not(admin):
    reply = {"errors": True, "items": [{"create": {"status": 409}}, {"create": {"status": 400}}]}
    server = Collector(body=json.dumps(reply).encode())
    try:
        add_events(admin, 1)
        target(admin, kind="elastic", endpoint=server.url)
        siem.run(job(admin), {})
        assert row(admin)["last_error"] == "elastic_item_400"
        server.reply = json.dumps({"errors": True, "items": [{"create": {"status": 409}}]}).encode()
        release(admin)
        siem.run(job(admin), {})
        assert row(admin)["cursor_seq"] == 1
    finally:
        server.stop()


def test_otlp_posts_json_logs(admin, collector):
    add_events(admin, 2)
    target(admin, kind="otlp", endpoint=collector.url, secret_ref="env:MINT_SIEM_K")
    siem.run(job(admin), {"MINT_SIEM_K": "bearer-1"})
    headers, body = collector.requests[0]
    assert headers["Authorization"] == "Bearer bearer-1"
    assert len(json.loads(body)["resourceLogs"][0]["scopeLogs"][0]["logRecords"]) == 2


class Tcp(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def __init__(self):
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                chunks = []
                while chunk := self.request.recv(4096):
                    chunks.append(chunk)
                self.server.data += b"".join(chunks)

        super().__init__((LOOPBACK, 0), Handler)
        self.data = b""
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"tcp://{LOOPBACK}:{self.server_address[1]}"


def frames(data):
    out = []
    while data:
        size, _, data = data.partition(b" ")
        out.append(data[: int(size)])
        data = data[int(size) :]
    return out


@pytest.mark.parametrize("kind", ["syslog", "cef"])
def test_syslog_over_tcp_uses_octet_counting_and_cef_wraps_the_line(admin, kind):
    add_events(admin, 2)
    server = Tcp()
    try:
        target(admin, kind=kind, endpoint=server.url)
        siem.run(job(admin), {})
    finally:
        server.shutdown()
        server.server_close()
    lines = frames(server.data)
    assert len(lines) == 2 and all(line.startswith(b"<109>1 ") for line in lines)
    assert (b"CEF:0|MINT" in lines[0]) == (kind == "cef")
    assert (b"[mint@32473 " in lines[0]) == (kind == "syslog")
    assert row(admin)["cursor_seq"] == 2


def test_syslog_over_udp_sends_one_datagram_per_event(admin):
    add_events(admin, 2)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LOOPBACK, 0))
    sock.settimeout(5)
    try:
        target(admin, kind="syslog", endpoint=f"udp://{LOOPBACK}:{sock.getsockname()[1]}")
        siem.run(job(admin), {})
        got = [sock.recv(65535) for _ in range(2)]
    finally:
        sock.close()
    assert all(b"server_approved" in g for g in got) and row(admin)["cursor_seq"] == 2


def test_test_request_is_handled_by_the_runner_and_reports_the_error_code(admin, collector):
    target(admin, endpoint=collector.url)
    assert siem.request_test(admin, INSTANCE, "t1") and not siem.request_test(admin, INSTANCE, "x")
    siem.run(job(admin), {})
    t = row(admin)
    assert t["last_test_at"] is not None and t["last_test_error"] is None
    assert json.loads(collector.requests[0][1])["event"]["kind"] == "siem_test"
    siem.run(job(admin), {})  # 같은 요청은 한 번만 처리한다
    assert len(collector.requests) == 1
    dead = socket.socket()
    dead.bind((LOOPBACK, 0))
    port = dead.getsockname()[1]
    dead.close()
    target(admin, name="t2", endpoint=f"http://{LOOPBACK}:{port}")
    siem.request_test(admin, INSTANCE, "t2")
    siem.run(job(admin), {})
    assert row(admin, "t2")["last_test_error"] == "connection_refused"


def test_listing_hides_the_secret_and_the_path(admin):
    add_events(admin, 3)
    target(
        admin,
        endpoint="https://s.test:8088/services/collector/event?k=1",
        secret_ref="env:MINT_SIEM_T_TOKEN",
        from_start=False,
    )
    (t,) = siem.listing(admin, INSTANCE)
    assert (t["address"], t["secret_source"], t["backlog"]) == ("https://s.test:8088", "env", 0)


def test_syslog_targets_refuse_a_token(admin):
    with pytest.raises(siem.ControlError):
        target(admin, kind="syslog", endpoint="tls://s.test", secret_ref="env:MINT_SIEM_X")


def test_a_token_is_read_only_from_siem_variables_or_the_secrets_folder(admin):
    for ref in ("env:MINT_DATABASE_URL", "env:MINT_LITELLM_KEY", "file:/proc/self/environ",
                "file:/run/secrets/../../etc/passwd"):
        with pytest.raises(ControlError, match="MINT_SIEM_"):
            siem.check_secret_ref(ref)
        with pytest.raises(siem.SendError):
            siem.read_secret(ref, {"MINT_DATABASE_URL": "postgresql://secret"})
    siem.check_secret_ref("env:MINT_SIEM_HEC_TOKEN")
    siem.check_secret_ref("file:/run/secrets/hec_token")


def test_a_token_typed_on_screen_is_sealed_and_read_back_by_the_runner(admin, monkeypatch):
    monkeypatch.setenv("MINT_EXPORT_HMAC_KEY", "k" * 43)
    kw = {"kind": "hec", "endpoint": "https://s.test:8088", "options": {}, "from_start": True,
          "created_by": "root"}
    siem.add(admin, INSTANCE, name="t1", secret_ref=None, token="tok-123", **kw)
    row = fetchone(admin, "SELECT * FROM mint.siem_targets WHERE name = 't1'")
    assert row["secret_ref"] == "sealed:" and b"tok-123" not in bytes(row["sealed_secret"])
    assert siem.read_secret(row["secret_ref"], {}, row) == "tok-123"
    assert "sealed_secret" not in siem.listing(admin, INSTANCE)[0]
    with pytest.raises(siem.SendError):  # 다른 대상 이름으로는 열리지 않는다
        siem.read_secret("sealed:", {}, {**row, "name": "other"})
    with pytest.raises(ControlError):
        siem.add(admin, INSTANCE, name="t2", secret_ref="env:MINT_SIEM_A", token="t", **kw)


def test_ocsf_api_activity_keeps_only_masked_decision_fields():
    row = decision_row()
    event = siem.ocsf_event(siem.build_record(row, INSTANCE))
    assert (event["category_uid"], event["class_uid"], event["type_uid"]) == (6, 6003, 600399)
    assert event["time"] == 946684799123
    assert event["metadata"]["version"] == "1.4.0"
    assert event["metadata"]["uid"] == str(row["event_id"])
    assert event["metadata"]["profiles"] == ["security_control"]
    assert event["actor"]["user"]["uid"] == "alice"
    assert event["src_endpoint"]["uid"] == INSTANCE
    assert event["api"] == {"operation": "read", "service": {"name": "docs"}}
    assert event["unmapped"]["policy_ids"] == ["P1", "P2"]
    assert event["unmapped"]["approval_id"] == "ap-1"
    assert (event["action_id"], event["status_id"], event["severity_id"]) == (2, 2, 3)
    text = json.dumps(event, ensure_ascii=False)
    assert "hunter2" not in text and "비밀 값" not in text and "arguments" not in text
    row["payload"] = {"v": 2, "enforced_action": "allow", "tool": KEY, "outcome": "observed"}
    row["kind"] = "discovery_evaluated"
    allowed = siem.ocsf_event(siem.build_record(row, INSTANCE))
    assert (allowed["type_uid"], allowed["action_id"], allowed["status_id"]) == (600302, 1, 0)
    assert KEY not in json.dumps(allowed)


@pytest.mark.parametrize(
    "outcome, status", [("success", 1), ("tool_error", 2), ("unknown", 0), ("output_blocked", 2)]
)
def test_ocsf_does_not_infer_tool_success_from_the_decision(outcome, status):
    kind = "call_outcome_unknown" if outcome == "unknown" else "call_response_received"
    row = decision_row(kind=kind, payload={"outcome": outcome, "result": "private-result"})
    event = siem.ocsf_event(siem.build_record(row, INSTANCE))
    assert event["status_id"] == status
    assert "action_id" not in event and "private-result" not in json.dumps(event)


@pytest.mark.parametrize(
    "kind, decision, status",
    [
        ("approval_granted", None, 1),
        ("call_approval_rejected", None, 2),
        ("intake_decided", "approved", 1),
        ("intake_decided", "exception", 1),
        ("intake_decided", "rejected", 2),
    ],
)
def test_ocsf_entity_is_the_approval_or_intake(kind, decision, status):
    row = decision_row(
        kind=kind,
        actor="reviewer",
        subject=None,
        source_key=f"approval:a1:3:{kind}",
        payload={"decision": decision, "reason": "private-note"},
    )
    event = siem.ocsf_event(siem.build_record(row, INSTANCE))
    assert (event["category_uid"], event["type_uid"], event["status_id"]) == (3, 300499, status)
    assert event["actor"]["user"]["uid"] == "reviewer"
    assert event["entity"]["uid"] == "a1"
    assert event["unmapped"].get("decision") == decision
    assert "private-note" not in json.dumps(event)


def test_ocsf_finding_lifecycle_has_one_finding_and_distinct_events():
    uids = set()
    for version, (kind, status) in enumerate(
        [("alert_opened", 1), ("alert_acknowledged", 2), ("alert_resolved", 4)], 1
    ):
        row = decision_row(
            kind=kind,
            source_key=f"alert:alert1:{version}:{kind}",
            payload={"kind": "call_spike", "severity": "high"},
        )
        event = siem.ocsf_event(siem.build_record(row, INSTANCE))
        assert (event["category_uid"], event["class_uid"]) == (2, 2004)
        assert (event["type_uid"], event["status_id"]) == (200400 + version, status)
        assert event["finding_info"]["uid"] == "alert1"
        if version == 1:
            assert event["severity_id"] == 4
        uids.add(event["metadata"]["uid"])
    assert len(uids) == 3


@pytest.mark.parametrize(
    "url",
    [
        "http://s.test",
        "https://u:p@s.test",
        "https://s.test/?k=x",
        "https://s.test/#x",
        "https://s.test:invalid",
    ],
)
def test_ocsf_invalid_endpoint_refused_on_save_and_delivery(url, monkeypatch):
    with pytest.raises(ControlError):
        siem.normalize_endpoint("ocsf", url)
    monkeypatch.setattr(siem.httpx, "Client", lambda **opts: pytest.fail("unexpected send"))
    t = {"kind": "ocsf", "endpoint": url, "secret_ref": None, "options": {}}
    with pytest.raises(siem.SendError):
        siem.deliver(t, [siem.probe_record(INSTANCE)])


@pytest.fixture
def secure_receiver(tmp_path, monkeypatch):
    import ipaddress
    import ssl
    from datetime import timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    monkeypatch.setenv("NO_PROXY", LOOPBACK)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "receiver")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(LOOPBACK))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    ca, private = tmp_path / "receiver.pem", tmp_path / "key.pem"
    ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(ca, private)
    server = Collector(tls=ctx)
    try:
        yield (
            server,
            {
                "kind": "ocsf",
                "endpoint": server.url.replace("http:", "https:") + "/events",
                "options": {"ca_file": str(ca)},
                "secret_ref": "env:MINT_SIEM_TOKEN",
                "name": "soc",
                "instance_id": INSTANCE,
                "cursor_seq": 0,
            },
        )
    finally:
        server.stop()


def test_ocsf_https_probe_and_redelivery_after_partial_failure(secure_receiver, monkeypatch):
    server, t = secure_receiver
    env = {"MINT_SIEM_TOKEN": "test-token"}
    siem.deliver(t, [siem.probe_record(INSTANCE)], env)
    headers, body = server.requests.pop()
    assert headers["Content-Type"] == "application/json"
    assert headers["Authorization"] == "Bearer test-token"
    assert json.loads(body)["metadata"]["log_name"] == "siem_test"
    assert b"test-token" not in body
    rows = [
        decision_row(seal_seq=1),
        decision_row(
            kind="approval_granted", source_key="approval:x:1:approval_granted", seal_seq=2
        ),
        decision_row(kind="alert_opened", source_key="alert:y:1:alert_opened", seal_seq=3),
    ]
    sent, errors = [], []
    monkeypatch.setattr(siem, "fetchall", lambda conn, sql, args: rows[args[1] :])

    def delivered(conn, target, seq, count):
        sent.append((seq, count))
        if seq == 1:
            server.status = 503

    monkeypatch.setattr(siem, "_delivered", delivered)
    monkeypatch.setattr(siem, "_failed", lambda conn, t, code, count: errors.append((code, count)))
    siem._forward(job(None), t, env)
    assert sent == [(1, 1)] and errors == [("http_503", 1)] and t["cursor_seq"] == 1
    server.status = 200
    siem._forward(job(None), t, env)
    assert sent == [(1, 1), (2, 1), (3, 1)] and t["cursor_seq"] == 3
    events = [json.loads(body) for _, body in server.requests]
    assert [e["class_uid"] for e in events] == [6003, 3004, 3004, 2004]
    assert events[1] == events[2]
    for headers, body in server.requests:
        assert headers["Idempotency-Key"] == json.loads(body)["metadata"]["uid"]


def test_ocsf_persisted_target_and_worker_probe(admin, secure_receiver):
    server, config = secure_receiver
    target(admin, kind="ocsf", endpoint=config["endpoint"], **config["options"])
    assert siem.request_test(admin, INSTANCE, "t1")
    add_events(admin, 1)
    siem.run(job(admin), {})
    assert [json.loads(b)["metadata"]["log_name"] for _, b in server.requests] == [
        "siem_test",
        "server_approved",
    ]
    stored = row(admin)
    assert stored["last_test_error"] is None and stored["last_test_at"]
    assert stored["cursor_seq"] == stored["sent_total"] == 1


def test_ocsf_verifies_the_receiver_certificate_and_rejects_redirects(secure_receiver):
    server, target = secure_receiver
    env = {"MINT_SIEM_TOKEN": "test-token"}
    probe = [siem.probe_record(INSTANCE)]
    with pytest.raises(siem.SendError) as rejected:
        siem.deliver({**target, "options": {}}, probe, env)
    assert rejected.value.code == "tls_error" and not server.requests
    server.status = 307
    with pytest.raises(siem.SendError, match="http_307"):
        siem.deliver(target, probe, env)
    assert len(server.requests) == 1


def test_original_http_format_still_acknowledges_a_whole_batch(collector, monkeypatch):
    rows = [decision_row(seal_seq=i) for i in (1, 2)]
    target = {
        "kind": "hec",
        "instance_id": INSTANCE,
        "endpoint": collector.url,
        "cursor_seq": 0,
        "options": {},
        "secret_ref": None,
    }
    sent = []
    monkeypatch.setenv("NO_PROXY", LOOPBACK)
    monkeypatch.setattr(siem, "fetchall", lambda *args: rows)
    monkeypatch.setattr(siem, "_delivered", lambda conn, t, seq, n: sent.append((seq, n)))
    siem._forward(job(None), target, {})
    assert sent == [(2, 2)]
    assert len(collector.requests) == 1
    assert collector.ids() == [str(r["event_id"]) for r in rows]


def test_ocsf_upgrade_preserves_the_old_cursor_and_sealed_token(admin):
    from mint_litellm.control.db import migrate

    # 일회용 DB에서 이전 제약을 재현해 같은 마이그레이션 실행기로 올린다.
    name = next(n for n, _ in migrate._migration_files() if n.endswith("_siem_ocsf"))
    with admin.transaction():
        admin.execute(
            "ALTER TABLE mint.siem_targets DROP CONSTRAINT siem_targets_kind_check,"
            " ADD CONSTRAINT siem_targets_kind_check"
            " CHECK (kind IN ('syslog', 'cef', 'hec', 'elastic', 'otlp'))"
        )
        admin.execute("DELETE FROM mint.schema_migrations WHERE name = %s", (name,))
        admin.execute(
            "INSERT INTO mint.siem_targets"
            " (instance_id, name, kind, endpoint, cursor_seq, secret_ref,"
            " sealed_secret, created_by)"
            " VALUES (%s, 'old', 'hec', 'https://s.test', 37, 'sealed:', %s, 'root')",
            (INSTANCE, b"sealed"),
        )
        assert migrate.apply_migrations(admin) == [name]
        target(admin, kind="ocsf", endpoint="https://s.test/events")
        old = row(admin, "old")
        assert (old["cursor_seq"], old["sealed_secret"]) == (37, b"sealed")
        assert row(admin)["kind"] == "ocsf"
        assert migrate.apply_migrations(admin) == []
