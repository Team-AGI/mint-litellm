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


def fake_cli(root, list_args, submit_response, show_response=None):
    fake = root / "fake_mint.py"
    fake.write_text(
        f"""import json
import os
import sys
from pathlib import Path
args = sys.argv[1:]
with Path(os.environ["MINT_FAKE_LOG"]).open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\\n")
if args == {list_args!r}:
    print(os.environ["MINT_FAKE_LIST"])
elif args[:2] == ["request", "show"]:
    print({show_response!r})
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

    def run_helper(self, argv, document=None, fail=False):
        env = {
            "MINT_FAKE_LOG": str(self.log),
            "MINT_FAKE_LIST": json.dumps(self.empty if document is None else document),
            "MINT_FAKE_FAIL": "yes" if fail else "",
        }
        out = io.StringIO()
        err = io.StringIO()
        with (patch.dict(os.environ, env), patch.object(sys, "argv", ["intake.py", *argv]),
              patch.object(intake, "cli_prefix", return_value=self.cli),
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
        self.assertEqual(len(self.calls()), 2)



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
            self.list_args,
            ["server", "add", self.address, "--purpose=" + self.purpose, "--yes", "--json"],
        ])
        self.assertEqual(intake.target_name("https://mcp.api.example.com/mcp"), "example_com")
        self.assertEqual(intake.target_name("https://github.com/example/my-repo"), "my_repo")

    def test_existing_request_and_status_are_reads(self):
        document = {"requests": [self.row, {**self.row, "kind": "권한 요청"}]}
        status = {key: value for key, value in self.row.items() if key != "kind"}
        self.assertEqual(self.submit(document=document)[1], {"state": "같은 이름의 기존 신청", "requests": [status]})
        number = self.request_id[:8]
        self.assertEqual(self.run_helper(["status", "--id=" + number], document)[1], {"request": status})
        self.assertEqual(self.calls(), [self.list_args, ["request", "show", number, "--json"]])

    def test_unavailable_list_does_not_submit(self):
        self.assertEqual(self.submit(document={})[0], 1)
        self.assertEqual(self.calls(), [self.list_args])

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
