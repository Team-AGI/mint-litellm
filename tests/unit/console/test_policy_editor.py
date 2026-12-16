"""관리 화면의 선언형 초안이 실제 판정 번들과 연결되는지 확인한다."""

import json
import shutil
import socket
import subprocess
import tarfile
import time
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest

from mint_litellm.console.pages import policy_editor as pages
from mint_litellm.control import policy_versions
from mint_litellm.control.errors import ControlError
from mint_litellm.control.services import policy_editor as editor
from mint_litellm.plugin.policy import bundle

from .test_screen_polish import render

ROOT = Path(__file__).resolve().parents[3]
OPA = shutil.which("opa")


def policy_source(tmp_path):
    return policy_versions.PolicySource(
        ROOT, OPA or "opa", tmp_path / "mint.tar.gz", "http://opa.invalid", 30,
    )


def rule(**values):
    return {"id": "ORG-TEST", "name": "조직 규칙", "org": "", "server": "",
            "tool": "", "action_type": "", "risk_grade": "", "outcome": "Block", **values}


def evaluate(path, sample):
    result = subprocess.check_output(
        [OPA, "eval", "--fail", "--bundle", str(path), "--stdin-input", "--format=raw",
         "data.mint.decision"],
        input=json.dumps(sample).encode(),
    )
    return json.loads(result)


@pytest.mark.parametrize(("mode", "base_rules", "error"), [
    ("replace", [], "invalid organization catalog"),
    ("overlay", ["R2"], "invalid catalog"),
])
def test_external_sources_cannot_use_the_editor_catalog_exception(
    tmp_path, monkeypatch, mode, base_rules, error,
):
    monkeypatch.setattr(bundle, "_validate_organization_bundle", Mock())
    base = policy_source(tmp_path)
    with editor.candidate(base, {"mode": mode, "base_rules": base_rules, "rules": []}) as source:
        options = {"organization_mode": mode, "organization_dir": source.organization_dir}
        with pytest.raises(ValueError, match=error):
            bundle.prepare_bundle(ROOT, "external", **options)
        prepared = policy_versions._prepare(source, "web-test")
    assert [rule["id"] for rule in bundle.organization_catalog(prepared)["rules"]] == base_rules


def test_empty_replacement_contains_no_default_rule_module(tmp_path, monkeypatch):
    monkeypatch.setattr(bundle, "_validate_organization_bundle", Mock())
    base = policy_source(tmp_path)
    with editor.candidate(base, {"mode": "replace", "base_rules": [], "rules": []}) as source:
        prepared = bundle.prepare_bundle(
            source.root, "web-test", opa=source.opa, organization_mode=source.organization_mode,
            organization_dir=source.organization_dir, editor_catalog=source.editor_catalog,
        )
    base.bundle_path.write_bytes(prepared.archive)
    with tarfile.open(base.bundle_path) as tar:
        assert "mint/policy.rego" not in tar.getnames()
    assert bundle.organization_catalog(prepared) == {"rules": []}


def test_draft_rule_edit_and_delete_only_update_the_document(monkeypatch):
    ctx = Mock()
    stored = {"mode": "replace", "base_rules": [], "rules": []}
    monkeypatch.setattr(editor, "_current", lambda *_: stored)

    def write(context, revision, document):
        assert context is ctx and revision == 4
        stored.update(document)

    monkeypatch.setattr(editor, "_write", write)
    editor.save_rule(ctx, 4, "", rule(server="docs", outcome="Alert"))
    identifier = stored["rules"][0]["id"]
    editor.save_rule(ctx, 4, identifier, rule(server="docs", outcome="Block"))
    assert stored["rules"][0]["id"] == identifier
    assert stored["rules"][0]["outcome"] == "Block"
    editor.delete_rule(ctx, 4, identifier)
    assert stored["rules"] == []


def test_web_editor_requires_admin_before_accessing_a_draft():
    actor = SimpleNamespace(ctx=SimpleNamespace(operator=SimpleNamespace(role="viewer")))
    with pytest.raises(ControlError, match="역할"):
        pages.editor_page(Mock(), actor)


def test_replace_editor_renders_without_builtin_options_and_with_csrf():
    context = {
        "ready": True,
        "active": {"state": "none"},
        "base_rules": [{"id": "R2", "description": "기본 호출별 승인"}],
        "saved": {"revision": 4, "document": {"mode": "replace", "base_rules": [], "rules": []}},
        "actions": {"read": "읽기"}, "risks": {"high": "높음"}, "outcomes": {"Block": "차단"},
    }
    html = render("policy_editor.html", **context)
    assert "빈 조직 정책에서 시작" in html and "사용할 기본 규칙" not in html
    assert 'name="csrf" value="t"' in html
    assert 'name="operation" value="apply"' in html and "검증 후 적용" in html


def test_admin_editor_requests_are_protected_and_persist_between_requests(world, admin, tmp_path):
    object.__setattr__(world.config, "policy_source", policy_source(tmp_path))
    path = "/policy/editor"
    viewer = world.session_client("viewer")
    assert viewer.get(path).status_code == 403
    assert viewer.post(path, data={
        "operation": "start", "mode": "overlay", "csrf": world.csrf(viewer),
    }).status_code == 403
    assert admin.post(path, data={"operation": "start", "mode": "replace"}).status_code == 403
    csrf = world.csrf(admin)
    started = admin.post(path, data={"operation": "start", "mode": "replace", "csrf": csrf})
    assert started.status_code == 303
    saved = admin.post(path, data={
        "operation": "save", "revision": "1", "csrf": csrf, "name": "시험 편집 규칙",
        "server": "srv-ok", "tool": "read", "outcome": "Block",
    })
    assert saved.status_code == 303
    assert "시험 편집 규칙" in admin.get(path).text
    row = world.query("SELECT document, revision FROM mint.policy_editor_drafts")[0]
    document, revision = row
    assert revision == 2 and document["rules"][0]["server"] == "srv-ok"
    stale = admin.post(path, data={
        "operation": "delete", "revision": "1", "csrf": csrf, "rule_id": document["rules"][0]["id"],
    })
    assert stale.status_code == 409 and "시험 편집 규칙" in stale.text
    assert world.query("SELECT document, revision FROM mint.policy_editor_drafts")[0] == row


@pytest.mark.skipif(not OPA, reason="requires OPA CLI")
def test_an_edited_bundle_runs_the_selected_conditions_and_base_rules(tmp_path):
    base = policy_source(tmp_path)
    sample = bundle._contract_inputs()[3]
    sample["tool"].update(action_type="read", risk_grade="high")
    sample["settings"]["high_risk_tools"] = ["read"]

    def evaluate_document(document, value):
        with editor.candidate(base, document) as source:
            prepared = bundle.prepare_bundle(
                source.root, "web-test", opa=OPA, organization_mode=source.organization_mode,
                organization_dir=source.organization_dir, editor_catalog=source.editor_catalog,
            )
        base.bundle_path.write_bytes(prepared.archive)
        return evaluate(base.bundle_path, value)

    overlay = {"mode": "overlay", "base_rules": ["R2"], "rules": []}
    assert evaluate_document(overlay, sample)["decision"] == "RequireApproval"
    assert evaluate_document({**overlay, "base_rules": []}, sample)["decision"] == "Allow"
    custom = rule(org="o", server="s", tool="read", action_type="read", risk_grade="high")
    replacement = {"mode": "replace", "base_rules": [], "rules": [custom]}
    result = evaluate_document(replacement, sample)
    assert result["decision"] == "Block"
    assert result["policy_ids"] == ["ORG-TEST"]
    assert result["observable"] is False
    sample["tool"]["risk_grade"] = "medium"
    assert evaluate_document(replacement, sample)["decision"] == "Allow"
    sample["tool"]["risk_grade"] = "high"
    replacement["rules"] = [{**custom, "outcome": "Alert"}]
    alert = evaluate_document(replacement, sample)
    assert alert["decision"] == "Alert"
    assert alert["obligations"] == [{"type": "alert", "severity": "low"}]


@pytest.mark.skipif(not OPA, reason="requires OPA CLI")
def test_all_editor_base_rules_preserve_default_decisions_and_obligations(tmp_path):
    base = policy_source(tmp_path)
    default_path = tmp_path / "default.tar.gz"
    default_path.write_bytes(policy_versions._prepare(base, "parity").archive)
    identifiers = [rule["id"] for rule in editor.base_catalog(base)["rules"]]
    assert len(identifiers) == 11
    document = {"mode": "overlay", "base_rules": identifiers, "rules": []}
    with editor.candidate(base, document) as source:
        base.bundle_path.write_bytes(policy_versions._prepare(source, "parity").archive)

    invalid, unapproved, approved, high_risk = bundle._contract_inputs()
    combined = deepcopy(high_risk)
    combined["approval"]["conditions"].update(
        business_hours_only=True,
        business_hours={"tz": "UTC", "days": [1], "start": "09:00", "end": "18:00"},
        require_consent="호출 동의",
        require_user_confirmation={"tools": ["read"], "purpose": "호출 확인"},
    )
    managed = deepcopy(approved)
    managed["server"]["contract_status"] = "managed"
    managed["approval"]["conditions"]["allowed_arg_keys"] = []
    managed["arguments"] = {
        "keys": ["target"], "sizes": {},
        "patterns": {"url_external": True, "path_traversal": True,
                     "private_host": True, "secret_like": False},
    }
    local_unapproved = deepcopy(approved)
    local_unapproved["server"].update(identity_kind="stdio", exec_contract_sha256="a" * 64)
    local_changed = deepcopy(local_unapproved)
    local_changed["server"]["exec_approved_sha256"] = "b" * 64
    seen = set()
    samples = (
        invalid, unapproved, approved, high_risk, combined, managed,
        local_unapproved, local_changed,
    )
    for sample in samples:
        expected, actual = evaluate(default_path, sample), evaluate(base.bundle_path, sample)
        assert actual.pop("bundle_sha256") != expected.pop("bundle_sha256")
        assert actual == expected
        seen.update(actual["policy_ids"])
        if sample is combined:
            assert [item["type"] for item in actual["obligations"]] == [
                "require_call_approval", "require_consent", "require_user_confirmation",
            ]
            seen.add("R4")
    assert seen == set(identifiers)


@pytest.mark.skipif(not OPA, reason="requires OPA CLI")
def test_admin_applies_recovers_and_restores_the_live_policy(world, admin, tmp_path, monkeypatch):
    path = tmp_path / "mint.tar.gz"
    bundle.publish_bundle(path, bundle.prepare_bundle(ROOT, "initial", opa=OPA).archive)
    with socket.socket() as port:
        port.bind(("localhost", 0))
        addr = f"{port.getsockname()[0]}:{port.getsockname()[1]}"
    source = policy_versions.PolicySource(ROOT, OPA, path, f"http://{addr}", 8)
    process = subprocess.Popen(
        [OPA, "run", "--server", "--bundle", "--watch", "--addr", addr, str(path)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        with httpx.Client(base_url=source.opa_url, timeout=1, trust_env=False) as opa:
            for _ in range(50):
                try:
                    if opa.get("/health").is_success:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.1)
            else:
                pytest.fail("OPA가 시험 포트에서 시작하지 못했습니다.")

            object.__setattr__(world.config, "policy_source", source)
            route = "/policy/editor"
            csrf = world.csrf(admin)

            def submit(operation, **form):
                return admin.post(route, data={"operation": operation, "csrf": csrf, **form})

            sample = bundle._contract_inputs()[2]

            def evaluated():
                return opa.post("/v1/data/mint/decision", json={"input": sample}).json()["result"]

            assert submit("start", mode="replace").status_code == 303
            assert submit("save", revision=1, name="대상 읽기 차단", server="s",
                          tool="read", outcome="Block").status_code == 303
            applied = submit("apply", revision=2)
            assert applied.status_code == 303, applied.text
            blocked = evaluated()
            assert blocked["decision"] == "Block" and blocked["policy_ids"][0].startswith("ORG-")
            version = blocked["policy_version_id"]
            assert "현재 초안의 번들이 적용 중입니다" in admin.get(route).text

            assert submit("save", revision=2, name="동일 호출 허용", server="s", tool="read",
                          outcome="Allow", rule_id=blocked["policy_ids"][0]).status_code == 303
            wait = bundle._wait_until_loaded

            async def fail_new_policy(client, url, prepared, timeout):
                if prepared.policy_version_id != version:
                    raise TimeoutError
                await wait(client, url, prepared, timeout)

            with monkeypatch.context() as trial:
                trial.setattr(bundle, "_wait_until_loaded", fail_new_policy)
                assert submit("apply", revision=3).status_code == 400
            assert evaluated()["policy_version_id"] == version
            assert evaluated()["decision"] == "Block"

            restored = submit("restore")
            assert restored.status_code == 303, restored.text
            assert evaluated()["decision"] == "Allow"
            assert "(default)" in admin.get(route).text
    finally:
        process.terminate()
        process.wait(timeout=10)
