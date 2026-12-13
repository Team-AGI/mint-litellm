"""Test the helper with a child-process fake PC CLI and no network."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import intake


def fake_cli(root, list_args, submit_response, show_response=None, flavor="mfl"):
    fake = root / (flavor + "_mint.py")
    fake.write_text(
        f"""import json
import os
import sys
from pathlib import Path
args = sys.argv[1:]
with Path(os.environ["MINT_FAKE_LOG"]).open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\\n")
if args[-1:] == ["--help"]:
    helps = {{
        ("server", "add"): "--purpose --yes --json",
        ("request", "list"): "--fields --json",
    }} if {flavor!r} == "mfl" else {{("request",): "--source --purpose"}}
    if tuple(args[:-1]) not in helps:
        sys.exit(2)
    print(helps[tuple(args[:-1])])
elif args == {list_args!r}:
    print(os.environ["MINT_FAKE_LIST"])
elif args[:2] == ["request", "show"]:
    print({show_response!r})
elif os.environ.get("MINT_FAKE_FAIL") == "conflict":
    print("같은 서버가 진행 중이거나 이미 승인되었습니다", file=sys.stderr)
    sys.exit(1)
elif os.environ.get("MINT_FAKE_FAIL"):
    sys.exit(1)
else:
    print({submit_response!r})
""", encoding="utf-8",
    )
    return [sys.executable, "-X", "utf8", "-B", str(fake)]


class IntakeTest:
    address = "https://docs.example.com/mcp"
    purpose = '정책 문장 "검토" & $(example) %PATH%를 검색합니다'

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.log = self.root / "argv.jsonl"

    def run_helper(self, argv, document=None, fail=False, candidates=None):
        env = {
            "MINT_FAKE_LOG": str(self.log),
            "MINT_FAKE_LIST": json.dumps(self.empty if document is None else document),
            "MINT_FAKE_FAIL": str(fail) if fail else "",
        }
        selector = (patch.object(intake, "cli_prefix", return_value=self.cli) if candidates is None else
                    patch.object(intake, "executable_prefix", side_effect=candidates.__getitem__))
        out = io.StringIO()
        err = io.StringIO()
        with (patch.dict(os.environ, env), patch.object(sys, "argv", ["intake.py", *argv]),
              selector,
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            code = intake.main()
        return code, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()

    def submit(self, address=None, purpose=None, **settings):
        return self.run_helper([
            "submit", "--address=" + (self.address if address is None else address),
            "--purpose=" + (self.purpose if purpose is None else purpose),
        ], **settings)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text("utf-8").splitlines()] if self.log.exists() else []

    def test_invalid_inputs_do_not_call_cli(self):
        for address in (
            "https://employee:secret@docs.example.com/mcp", self.address + "?token=private", "not-url"
        ):
            self.assertEqual(self.submit(address=address)[0], 1)
        self.assertEqual(self.submit(purpose="업무 목적입니다 password=secret")[0], 1)
        self.assertEqual(self.calls(), [])

    def test_submit_failure_does_not_repeat_mutation(self):
        code, response, error = self.submit(fail=True)
        self.assertEqual(code, 1)
        self.assertIsNone(response)
        self.assertIn("상태를 조회", error)
        self.assertEqual(len(self.calls()), 1)



class MflIntakeTest(IntakeTest, unittest.TestCase):
    empty = {"requests": []}
    request_id = "3f2a9c1b-3ede-4de6-a75a-91fb9d61f296"

    def setUp(self):
        super().setUp()
        self.list_args = ["request", "list", "--json"]
        self.receipt = {"id": self.request_id, "server_id": "docs_example_com", "state": "접수"}
        self.row = {**self.receipt, "kind": "서버 신청", "state": "승인 대기", "stage": "review"}
        self.cli = fake_cli(
            self.root, self.list_args, json.dumps({"request": self.receipt}), json.dumps(self.row),
        )

    def test_submit_and_preserve_literal_arguments(self):
        code, reply, _ = self.submit()
        self.assertEqual((code, reply), (0, {"request": self.receipt}))
        self.assertEqual(self.calls(), [
            ["server", "add", self.address, "--purpose=" + self.purpose, "--yes", "--json"],
        ])
        self.assertEqual(intake.target_name("https://mcp.api.example.com/mcp"), "example_com")
        self.assertEqual(intake.target_name("https://github.com/example/my-repo"), "my_repo")

    def test_address_status_matches_server_name_and_number_reads_exact_row(self):
        document = {"requests": [self.row, {**self.row, "kind": "권한 요청"}]}
        status = {key: value for key, value in self.row.items() if key != "kind"}
        self.assertEqual(self.run_helper(["status", "--address=" + self.address], document)[1],
                         {"requests": [status], "matched_by": "서버 이름", "server_id": "docs_example_com"})
        number = self.request_id[:8]
        self.assertEqual(self.run_helper(["status", "--id=" + number], document)[1], {"request": status})
        self.assertEqual(self.calls(), [self.list_args, ["request", "show", number, "--json"]])

    def test_unavailable_list_fails_status_without_a_write(self):
        self.assertEqual(self.run_helper(["status"], document={})[0], 1)
        self.assertEqual(self.calls(), [self.list_args])

    def test_same_host_different_path_is_sent_with_the_exact_url(self):
        other_path = "https://docs.example.com/other"
        self.assertEqual(self.submit(address=other_path, document={"requests": [self.row]})[1],
                         {"request": self.receipt})
        self.assertEqual(self.calls(), [
            ["server", "add", other_path, "--purpose=" + self.purpose, "--yes", "--json"],
        ])

    def test_existing_server_conflict_does_not_retry_with_a_new_name(self):
        code, reply, error = self.submit(fail="conflict")
        self.assertEqual((code, reply), (1, None))
        self.assertIn("주소와 상태를 확인", error)
        self.assertEqual(len(self.calls()), 1)

    def test_auto_detection_uses_employee_mfl_when_mint_is_standalone(self):
        standalone = fake_cli(self.root, ["requests", "--json"], "standalone", flavor="sa")
        code, reply, _ = self.submit(candidates={"mint": standalone, "mint-litellm": self.cli})
        self.assertEqual((code, reply), (0, {"request": self.receipt}))
        self.assertEqual(self.calls(), [
            ["server", "add", "--help"], ["server", "add", "--help"], ["request", "list", "--help"],
            ["server", "add", self.address, "--purpose=" + self.purpose, "--yes", "--json"],
        ])

    def test_explicit_renamed_cli_does_not_fall_back(self):
        other = fake_cli(self.root, [], "admin", flavor="admin")
        args = ["--cli=renamed", "status"]
        self.assertEqual(self.run_helper(args, candidates={"renamed": other})[0], 1)
        self.assertEqual(self.run_helper(args, candidates={"renamed": self.cli})[0], 0)
        self.assertEqual(self.calls(), [
            ["server", "add", "--help"], ["server", "add", "--help"], ["request", "list", "--help"],
            self.list_args,
        ])

    def test_windows_uses_installed_python_entry(self):
        shim = self.root / "mint.cmd"
        python = self.root / "python.exe"
        entry = self.root / "mint_kit.py"
        python.touch()
        entry.touch()
        shim.write_text(f'@echo off\n"{python}" -I -B "{entry}" %*\n', encoding="utf-8")
        self.assertEqual(intake.windows_prefix(shim),
                         [str(python), "-X", "utf8", "-I", "-B", str(entry)])


if __name__ == "__main__":
    unittest.main()
