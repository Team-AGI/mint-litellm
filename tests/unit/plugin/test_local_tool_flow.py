"""로컬 실행기 뒤의 시험 서버가 받은 호출과 사용자 목록, 원본 보고를 함께 확인한다."""

import io
import json
import subprocess
import sys

from plugin_helpers import approval, denial, resolved_server, snapshot, user_principal

from mint_litellm.endpoint.kit import mint_agent as agent
from mint_litellm.plugin.pipeline import denial_and_approval, derive_principal
from mint_litellm.plugin.snapshot import offline_policy_doc

SERVER = """
import json
import sys

for line in sys.stdin:
    msg = json.loads(line)
    if msg["method"] == "tools/list":
        result = {"tools": [{"name": name, "inputSchema": {"type": "object"}}
                            for name in ("echo", "hidden", "added")]}
    else:
        name = msg["params"]["name"]
        print(name, file=sys.stderr)
        result = {"content": [{"type": "text", "text": "ran:" + name}]}
    print(json.dumps({"id": msg["id"], "jsonrpc": "2.0", "result": result}))
"""


def test_list_call_and_server_log_agree_before_and_after_lifting_a_block(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "KIT_DIR", str(tmp_path))
    server = resolved_server()
    sid = server.server_id
    grant = approval(tools=("echo",), all_tools=True)
    block = denial(scope_type="server", scope_id=sid, server_id=sid, tools=("hidden",))
    names = ["echo", "hidden", "added"]
    requests = [{"id": 1, "method": "tools/list"}] + [
        {"id": i, "method": "tools/call", "params": {"name": name, "arguments": {}}}
        for i, name in enumerate(names, start=2)
    ]
    data = b"".join(json.dumps(dict(r, jsonrpc="2.0")).encode() + b"\n" for r in requests)

    def run(blocked):
        snap = snapshot(approvals=(grant,), denials=(block,) if blocked else ())
        who = derive_principal(snap, user_principal())
        rules = [("server", sid, sid, ["hidden"])] if blocked else []
        policy = offline_policy_doc(None, rules, [], [], snap.now)
        (tmp_path / agent.POLICY_FILE).write_text(json.dumps(policy), encoding="utf-8")

        def judge(name, args):
            decision = denial_and_approval(snap, who, server, name)
            if decision.results or not decision.selected:
                raise agent.Refuse("blocked")
            return name

        tap = agent.ToolListTap(str(tmp_path), sid)
        mediator = agent.Mediator(judge, lambda *args: None)
        replies, forwarded = io.BytesIO(), io.BytesIO()
        mediator.sink = replies
        mediator.feed(io.BytesIO(data), forwarded, tap.client_line)
        child = subprocess.run(
            [sys.executable, "-I", "-u", "-c", SERVER],
            input=forwarded.getvalue(),
            capture_output=True,
            timeout=10,
            check=True,
        )
        mediator.drain(io.BytesIO(child.stdout), replies, tap.server_line)
        results = {m["id"]: m["result"] for m in map(json.loads, replies.getvalue().splitlines())}
        visible = [t["name"] for t in results[1]["tools"]]
        assert visible == child.stderr.decode().splitlines()
        assert visible == (["echo", "added"] if blocked else names)
        for index, name in enumerate(names, start=2):
            if name in visible:
                assert results[index]["content"][0]["text"] == "ran:" + name
            else:
                assert results[index]["isError"] is True
        raw = json.loads((tmp_path / "tools" / f"{sid}.json").read_text(encoding="utf-8"))
        assert [t["name"] for t in raw["tools"]] == names

    run(True)
    run(False)
