"""upgrade policy·upgrade report 명령. DB를 쓰는 시험은 MINT_TEST_DATABASE_URL이 없으면 건너뛴다."""

import json
from pathlib import Path

import pytest

from mint_litellm import cli
from mint_litellm.plugin.policy import bundle as policy_bundle

from .test_cli import Cli, bootstrap

psycopg = pytest.importorskip("psycopg")

SHA = "b" * 64


@pytest.fixture
def mint(fresh_db, stub, capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return Cli(fresh_db, stub.url, capsys, tmp_path)


def test_report_says_nothing_is_left_on_a_clean_database_and_json_carries_the_list(mint):
    token = bootstrap(mint)
    code, out, err = mint.run("upgrade", "report", token=token)
    assert code == 0, err
    assert "사람이 정할 일: 없음" in out
    code, out, _ = mint.run("--json", "upgrade", "report", token=token)
    assert code == 0 and json.loads(out)["decisions"] == []


def fake_bundle(monkeypatch, sha=SHA):
    monkeypatch.setattr(
        policy_bundle, "prepare_bundle",
        lambda *a, **k: policy_bundle.PreparedBundle("probe", "c" * 64, sha, b""),
    )
    calls = []
    monkeypatch.setattr(cli, "_policy_activate", lambda run: calls.append(run.args.version))
    return calls


def set_active(mint, sha, monkeypatch, mode="default"):
    root = Path(__file__).resolve().parents[3]
    with monkeypatch.context() as patch:
        patch.setattr(policy_bundle.subprocess, "run", lambda *a, **kw: None)
        patch.setattr(policy_bundle, "_validate_organization_bundle", lambda *a: None)
        prepared = policy_bundle.prepare_bundle(
            root, "initial", organization_mode=mode,
            organization_dir=None if mode == "default" else root / "examples" / "policy" / mode,
        )
    (mint.tmp / "mint.tar.gz").write_bytes(prepared.archive)
    with psycopg.connect(mint.env["MINT_DATABASE_URL"], autocommit=True) as conn:
        conn.execute(
            "INSERT INTO mint.policy_versions (instance_id, id, catalog_sha256, bundle_sha256,"
            " status) VALUES ('clitest', 'initial', %s, %s, 'validated')",
            (sha or prepared.catalog_sha256, prepared.bundle_sha256),
        )
        conn.execute("UPDATE mint.policy_versions SET status = 'staged'")
        conn.execute("UPDATE mint.policy_versions SET status = 'active', activated_at = now(),"
                     " activated_by = 'boss'")


def test_policy_activates_a_new_version_only_when_the_catalog_hash_changed(mint, monkeypatch):
    token = bootstrap(mint)
    set_active(mint, "d" * 64, monkeypatch)
    calls = fake_bundle(monkeypatch)
    code, out, err = mint.run(
        "upgrade", "policy", "--bundle-path", "mint.tar.gz", "--opa-url", "http://opa", token=token,
    )
    assert code == 0, err
    assert calls == [f"catalog-{SHA[:12]}"] and "활성화했습니다" in out


def test_policy_leaves_an_unchanged_catalog_alone(mint, monkeypatch):
    token = bootstrap(mint)
    set_active(mint, SHA, monkeypatch)
    calls = fake_bundle(monkeypatch)
    code, out, err = mint.run(
        "upgrade", "policy", "--bundle-path", "mint.tar.gz", "--opa-url", "http://opa", token=token,
    )
    assert code == 0, err
    assert calls == [] and "같습니다" in out


def test_policy_check_only_reports_the_change(mint, monkeypatch):
    token = bootstrap(mint)
    set_active(mint, "d" * 64, monkeypatch)
    calls = fake_bundle(monkeypatch)
    code, out, _ = mint.run(
        "upgrade", "policy", "--bundle-path", "mint.tar.gz", "--check", token=token,
    )
    assert code == 0 and calls == [] and "활성화해야 합니다" in out


@pytest.mark.parametrize("check", [True, False])
@pytest.mark.parametrize("damage", ["missing", "corrupt", "stale", "only_previous"])
def test_unmatched_active_bundle_never_falls_back_to_default(mint, monkeypatch, damage, check):
    token = bootstrap(mint)
    set_active(mint, None, monkeypatch, "overlay")
    path = mint.tmp / "mint.tar.gz"
    if damage == "missing":
        path.unlink()
    elif damage == "only_previous":
        path.rename(mint.tmp / "mint.tar.gz.previous")
    elif damage == "stale":
        with monkeypatch.context() as patch:
            patch.setattr(policy_bundle.subprocess, "run", lambda *a, **kw: None)
            other = policy_bundle.prepare_bundle(Path(__file__).resolve().parents[3], "other")
        path.write_bytes(other.archive)
    else:
        path.write_bytes(b"not a bundle")
    before = path.read_bytes() if path.exists() else None
    calls = fake_bundle(monkeypatch)
    args = ["--check"] if check else []
    code, _, err = mint.run("upgrade", "policy", "--bundle-path", str(path), *args, token=token)
    assert code == 1 and "DB의 활성 판본" in err and not calls
    assert (path.read_bytes() if path.exists() else None) == before


@pytest.mark.parametrize("mode", ["overlay", "replace"])
def test_organization_policy_is_rechecked_without_default_activation(mint, monkeypatch, mode):
    token = bootstrap(mint)
    set_active(mint, None, monkeypatch, mode)
    calls = fake_bundle(monkeypatch)
    checked = []
    monkeypatch.setattr(
        policy_bundle, "_validate_organization_bundle", lambda *args: checked.append(args[3]),
    )
    code, out, err = mint.run("upgrade", "policy", "--bundle-path", "mint.tar.gz", token=token)
    assert code == 0, err
    assert checked == ["initial"] and not calls and "재검증해 유지" in out

    def incompatible(*args):
        raise ValueError("incompatible")

    monkeypatch.setattr(policy_bundle, "_validate_organization_bundle", incompatible)
    code, _, err = mint.run("upgrade", "policy", "--bundle-path", "mint.tar.gz", token=token)
    assert code == 1 and "호환되지 않습니다" in err and not calls


def test_preflight_reads_the_served_policy_without_an_operator(mint, monkeypatch):
    from mint_litellm.cli_upgrade import preflight_policy

    bootstrap(mint)
    monkeypatch.setenv("MINT_DATABASE_URL", mint.env["MINT_DATABASE_URL"])
    monkeypatch.setenv("MINT_INSTANCE_ID", "clitest")
    monkeypatch.setenv("MINT_OPA_BUNDLE_PATH", str(mint.tmp / "mint.tar.gz"))
    monkeypatch.setenv("MINT_POLICY_ROOT", str(mint.tmp))
    monkeypatch.delenv("MINT_OPERATOR_TOKEN", raising=False)
    preflight_policy()
    set_active(mint, SHA, monkeypatch)
    preflight_policy()
    (mint.tmp / "mint.tar.gz").write_bytes(b"changed")
    with pytest.raises(SystemExit, match="DB의 활성 판본"):
        preflight_policy()
    assert (mint.tmp / "mint.tar.gz").read_bytes() == b"changed"
