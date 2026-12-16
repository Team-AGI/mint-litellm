"""장치 증명은 직원에게 발급한 설치 키와 분리되며 관리 상태가 권한을 만들지 않는다."""

import hashlib
import json
import ssl
import urllib.error

import pytest
from test_kit_install import kit_module, make_kit, unpack

from mint_litellm.endpoint import evidence
from mint_litellm.endpoint.decide import ReportBody

POLICY = {"halt": None, "blocked": {"repo": ["write"]}, "review": {}}


def test_only_the_device_credential_can_confirm_the_applied_contracts_and_policy(
    tmp_path, reports, monkeypatch
):
    kit = make_kit(unpack(tmp_path), tmp_path, managed=True)
    state = kit.install()
    challenge = "a" * 64
    state["device_challenge"] = challenge
    key = b"k" * 32
    token = hashlib.sha256(kit.config["key"].encode()).hexdigest()
    version = kit.config["kit_version"]
    kit_module.save_offline_policy(kit.home, POLICY, 100, kit.programs)
    monkeypatch.setattr(kit, "device_key", lambda: None)
    unsigned = evidence.Receipt.model_validate(kit.policy_receipt(state))
    assert evidence.verify(unsigned, challenge, token, version, key.hex()) is None
    monkeypatch.setattr(kit, "device_key", lambda: key)
    assert kit.report(state, "installed")
    receipt = ReportBody.model_validate(reports[-1][2]).receipt
    expected = [
        {"name": n, "version": kit_module.contract_version(c)}
        for n, c in kit.local_contracts().items()
    ]
    assert receipt.policy == evidence.policy_hash(expected, POLICY)
    assert evidence.verify(receipt, challenge, token, version, key.hex()) == receipt.device
    assert evidence.verify(receipt, "b" * 64, token, version, key.hex()) is None
    assert evidence.verify(receipt, challenge, "other", version, key.hex()) is None
    assert evidence.verify(receipt, challenge, token, version, "1" * 64) is None
    assert key.hex() not in json.dumps(reports)
    kit_module.save_offline_policy(kit.home, {**POLICY, "blocked": {}}, 120, kit.programs)
    assert kit.policy_receipt(state)["policy"] != receipt.policy
    (kit.managed_dir / "managed-settings.json").write_text("{}")
    assert kit.policy_receipt(state) is None


def test_old_server_rejecting_optional_fields_still_gets_the_original_report(
    tmp_path, reports, monkeypatch
):
    kit = make_kit(unpack(tmp_path), tmp_path, managed=True)
    state = kit.install()
    state["install_failure"] = "certificate"
    requests = []

    def post(payload):
        requests.append(payload.copy())
        if len(requests) == 1:
            monkeypatch.setattr(kit_module, "last_http_error", [422])
            return None
        return {"recorded": True}

    monkeypatch.setattr(kit, "post_report", post)
    assert kit.report(state, "installed")
    assert requests[0]["install_failure"] == "certificate"
    assert "install_failure" not in requests[1] and "install_failure" not in state


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        (urllib.error.URLError(ssl.SSLCertVerificationError("private")), "certificate"),
        (PermissionError("private"), "permission"),
        (SystemExit("private"), "policy"),
        (TimeoutError("private"), "connection"),
        (urllib.error.HTTPError("url", 404, "private", {}, None), "credential"),
        (urllib.error.HTTPError("url", 503, "private", {}, None), "report"),
        (ValueError("private"), "install"),
    ],
)
def test_install_failure_reports_only_an_actionable_category(tmp_path, error, kind, reports):
    kit = make_kit(unpack(tmp_path), tmp_path, managed=True)
    assert kit_module.failure_kind(error) == kind
    assert (
        "확인" in kit_module.INSTALL_FAILURE[kind]
        or "받으십시오" in kit_module.INSTALL_FAILURE[kind]
    )
    kit.report_failure(kind)
    payload = reports[-1][2]
    assert "private" not in str(payload)
    assert payload["action"] == "failed" and payload["mode"] == "none"
    assert ReportBody.model_validate(payload).install_failure == kind


def test_receipt_distinguishes_hidden_tools_from_offline_only_blocks(tmp_path, reports):
    kit = make_kit(unpack(tmp_path), tmp_path, managed=True)
    state = kit.install()
    policy = {**POLICY, "hidden": {}}
    kit_module.save_offline_policy(kit.home, policy, 100, kit.programs)
    expected = [
        {"name": n, "version": kit_module.contract_version(c)}
        for n, c in kit.local_contracts().items()
    ]
    actual = kit.policy_receipt(state)["policy"]
    assert actual == evidence.policy_hash(expected, policy)
    assert actual != evidence.policy_hash(expected, POLICY)
