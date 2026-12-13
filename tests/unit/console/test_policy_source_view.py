"""현재 번들 파일에서 확인한 조직 정책과 화면에 노출하는 범위."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from mint_litellm.console import audit_report
from mint_litellm.plugin.policy import bundle

from .test_screen_polish import render

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_RULE = "관리자가 지정한 도구의 호출별 승인"


@pytest.fixture
def source(tmp_path, monkeypatch):
    path = tmp_path / "mint.tar.gz"
    actor = SimpleNamespace(
        conn=None, instance="test",
        config=SimpleNamespace(policy_source=SimpleNamespace(root=ROOT, bundle_path=path)),
    )
    row = {}
    monkeypatch.setattr(audit_report, "fetchone", lambda *_: row or None)
    monkeypatch.setattr(bundle.subprocess, "run", lambda *a, **k: None)
    monkeypatch.setattr(bundle, "_validate_organization_bundle", lambda *a, **k: None)

    def select(mode, candidate=None):
        if candidate is None and mode != "default":
            candidate = ROOT / "examples" / "policy" / mode
        prepared = bundle.prepare_bundle(
            ROOT, "verified-v1", organization_mode=mode, organization_dir=candidate,
        )
        path.write_bytes(prepared.archive)
        row.update(id=prepared.policy_version_id, bundle_sha256=prepared.bundle_sha256,
                   catalog_sha256=prepared.catalog_sha256)
        return prepared

    return actor, path, select


def panel(view, role="admin"):
    actor = SimpleNamespace(role=role)
    rules = (view["catalog"] or {}).get("rules", [])
    return render("_policy_source.html", actor=actor, active_policy=view, active_rules=rules)


@pytest.mark.parametrize("mode", ["default", "overlay", "replace"])
def test_the_view_shows_only_the_confirmed_bundle_catalog(source, mode):
    actor, _, select = source
    prepared = select(mode)
    view = audit_report.active_policy(actor)
    assert view["mode"] == mode and view["state"] == "match"
    assert view["bundle_sha256"] == prepared.bundle_sha256
    assert audit_report.active_catalog(actor) == view["catalog"]
    html = panel(view)
    assert "verified-v1" in html and "등록된 판본·해시와 일치" in html
    if mode == "replace":
        assert "ORG-001" in html and DEFAULT_RULE not in html
    else:
        assert DEFAULT_RULE in html and "ORG-001" not in html
    assert "policy activate" in html
    assert "policy activate" not in panel(view, "viewer")


def test_previous_backup_is_not_displayed_as_the_active_policy(source):
    actor, path, select = source
    select("replace")
    path.rename(path.with_name(path.name + ".previous"))
    view = audit_report.active_policy(actor)
    assert view["state"] == "unverified" and view["mode"] is None
    assert audit_report.active_catalog(actor) is None
    html = panel(view)
    assert "확인 불가" in html and "verified-v1" in html
    assert "ORG-001" not in html and DEFAULT_RULE not in html


def test_overlay_uses_its_own_catalog_when_provided(source, tmp_path):
    actor, _, select = source
    candidate = tmp_path / "org"
    data = candidate / "bundle" / bundle.DATA_FILE
    data.parent.mkdir(parents=True)
    data.write_text("{}", encoding="utf-8")
    rules = [{"id": f"R{i}", "description": f"조직 규칙 {i}"} for i in range(1, 5)]
    (candidate / "catalog.json").write_text(
        json.dumps({"rules": rules}, ensure_ascii=False), encoding="utf-8",
    )
    select("overlay", candidate)
    view = audit_report.active_policy(actor)
    assert view["mode"] == "overlay" and view["catalog"]["rules"] == rules
    assert DEFAULT_RULE not in panel(view)


def test_missing_bundle_configuration_is_distinct_from_no_active_version(source):
    actor, _, select = source
    assert "등록된 활성 정책 판본이 없습니다." in panel(audit_report.active_policy(actor))
    select("overlay")
    actor.config.policy_source = None
    view = audit_report.active_policy(actor)
    assert view["state"] == "unverified" and view["catalog"] is None
    assert "확인 불가" in panel(view)
