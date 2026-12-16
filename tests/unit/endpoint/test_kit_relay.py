"""설치 전용 중계의 초기화, 세션 유지, 인증 갱신과 실패 처리."""

import hashlib
import io
import json
import urllib.error

from test_kit_install import agent, kit_module, make_kit, unpack

from mint_litellm.endpoint import relay


class Response(io.BytesIO):
    def __init__(self, raw, **headers):
        super().__init__(raw)
        self.headers = headers


def test_relay_key_can_only_be_recovered_with_the_install_key_and_current_hash():
    sealed = relay.seal("instance", "install", "credential")
    token = hashlib.sha256(b"credential").hexdigest()
    assert b"credential" not in sealed
    assert relay.recover("instance", "install", sealed, token) == "credential"
    assert relay.recover("instance", "other", sealed, token) is None
    assert relay.recover("other", "install", sealed, token) is None
    assert relay.recover("instance", "install", sealed, "other") is None


def test_relay_carries_session_and_negotiated_protocol_and_refreshes_only_on_unauthorized(
    tmp_path, reports, monkeypatch
):
    kit = make_kit(unpack(tmp_path, gateway_key="dedicated"), tmp_path, managed=True)
    state = kit.install()
    assert "dedicated" not in str(state)
    creds = agent.RelayCredentials(str(kit.programs), str(kit.home / kit_module.KEY_REL))
    sent = []

    def send(req, timeout):
        headers = {k.lower(): v for k, v in req.header_items()}
        sent.append((req.full_url, headers))
        if req.full_url.endswith("/endpoint/relay"):
            return Response(b'{"key":"rotated"}')
        if len(sent) == 1:
            return Response(
                b'{"id":1,"result":{"protocolVersion":"v"}}', **{"Mcp-Session-Id": "session"}
            )
        if len(sent) == 2:
            raise urllib.error.HTTPError(req.full_url, 401, "no", {}, io.BytesIO())
        return Response(
            b'data: {"id":2,\ndata: "result":{"tools":[]}}\n\n',
            **{"Content-Type": "text/event-stream; charset=utf-8"},
        )

    monkeypatch.setattr(creds.opener, "open", send)
    incoming = io.BytesIO(b'{"id":1,"method":"initialize"}\n{"id":2,"method":"tools/list"}\n')
    outgoing = io.BytesIO()
    agent.relay_mcp(creds, incoming, outgoing)
    assert [json.loads(raw)["id"] for raw in outgoing.getvalue().splitlines()] == [1, 2]
    assert [headers["authorization"] for _, headers in sent] == [
        "Bearer dedicated",
        "Bearer dedicated",
        "Bearer sk-user",
        "Bearer rotated",
    ]
    assert sent[-1][1]["mcp-session-id"] == "session"
    assert sent[-1][1]["mcp-protocol-version"] == "v"
    assert creds.key() == "rotated"
    assert b"rotated" not in outgoing.getvalue()
    kit.config["key"] = "replacement"
    (kit.home / kit_module.KEY_REL).write_bytes(b"replacement\n")
    kit.save_gateway_secret(state, "new-device")
    assert creds.key() == "new-device"


def test_relay_does_not_replay_a_denied_or_ambiguous_call(tmp_path, reports, monkeypatch):
    kit = make_kit(unpack(tmp_path, gateway_key="dedicated"), tmp_path, managed=True)
    kit.install()
    creds = agent.RelayCredentials(str(kit.programs), str(kit.home / kit_module.KEY_REL))
    calls = []

    def fail(req, timeout):
        calls.append(req)
        raise urllib.error.HTTPError(req.full_url, 403, "sensitive", {}, io.BytesIO())

    monkeypatch.setattr(creds.opener, "open", fail)
    output = io.BytesIO()
    agent.relay_mcp(creds, io.BytesIO(b'{"id":1,"method":"tools/call"}\n'), output)
    assert len(calls) == 1
    assert json.loads(output.getvalue())["error"]["code"] == -32000
    assert b"sensitive" not in output.getvalue()
