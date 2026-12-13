"""Submit and read employee requests through the installed MINT PC CLI."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

SECRET = re.compile(
    r"\b(?:bearer\s+[A-Za-z0-9._~+/=-]{8,}|(?:api[_ -]?key|password|passwd|access[_ -]?token|client[_ -]?secret)"
    r"\s*[:=]\s*\S+|sk-(?:[\w-]{12,})|gh[pousr]_[\w]{16,}|github_pat_[\w]+)\b",
    re.IGNORECASE,
)


def parse_address(raw):
    address = raw.strip()
    try:
        parts = urlsplit(address)
        port = parts.port
    except ValueError:
        raise ValueError("주소는 올바른 HTTPS URL이어야 합니다.") from None
    if (parts.scheme != "https" or not parts.hostname or len(address) > ADDRESS_LIMIT
            or any(not c.isprintable() or c.isspace() or c == "\\" for c in address)):
        raise ValueError("주소는 올바른 HTTPS URL이어야 합니다.")
    if parts.username is not None or parts.password is not None or "?" in address or "#" in address:
        raise ValueError("계정, 쿼리, 조각을 제외한 도입 대상 주소를 입력하세요.")
    if SECRET.search(unquote(address)):
        raise ValueError("주소에 포함된 자격 증명을 제거하세요.")
    return address, parts, port


def executable_prefix(command):
    executable = shutil.which(command)
    if not executable:
        raise ValueError(CLI_UNAVAILABLE)
    path = Path(executable).absolute()
    if os.name == "nt" and path.suffix.lower() in (".cmd", ".bat"):
        return windows_prefix(path)
    return [str(path)]


def cli_prefix(explicit):
    for command in ((explicit,) if explicit else ("mint", "mint-litellm")):
        try:
            prefix = executable_prefix(command)
            add = call(prefix, ["server", "add", "--help"])
            listing = call(prefix, ["request", "list", "--help"])
        except ValueError:
            continue
        if all(flag in add for flag in ("--purpose", "--yes", "--json")) and "--fields" in listing and "--json" in listing:
            return prefix
    raise ValueError(CLI_UNAVAILABLE)


def call(prefix, args, write=False):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    try:
        result = subprocess.run(
            [*prefix, *args], stdin=subprocess.DEVNULL, capture_output=True,
            encoding="utf-8", errors="replace", timeout=120 if write else 30, env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError(UNCONFIRMED if write else LIST_UNAVAILABLE) from None
    if result.returncode:
        if write and "같은 서버가 진행 중이거나 이미 승인되었습니다" in result.stderr:
            raise ValueError("같은 이름의 서버가 진행 중이거나 등록돼 있습니다. 직원 콘솔에서 주소와 상태를 확인하세요.")
        raise ValueError(UNCONFIRMED if write else LIST_UNAVAILABLE)
    return result.stdout.strip()


def json_result(result, error):
    try:
        row = json.loads(result)
    except (ValueError, TypeError):
        raise ValueError(error) from None
    if not isinstance(row, dict):
        raise ValueError(error)
    return row


def rows_at(document, key):
    rows = document.get(key)
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError(LIST_UNAVAILABLE)
    return rows


def visible(row, fields):
    return {key: row[key] for key in fields if isinstance(row.get(key), str)}


def validated_purpose(raw):
    purpose = raw.strip()
    if not MIN_PURPOSE <= len(purpose) <= MAX_PURPOSE:
        raise ValueError(f"사용 목적은 {MIN_PURPOSE}~{MAX_PURPOSE}자로 적으세요.")
    if "\0" in purpose or SECRET.search(purpose):
        raise ValueError("사용 목적에 포함된 자격 증명을 제거하세요.")
    return purpose



ADDRESS_LIMIT = 2048
MIN_PURPOSE, MAX_PURPOSE = 1, 256
CLI_UNAVAILABLE = "MFL 직원용 CLI를 찾을 수 없습니다. 설치 명령 이름이나 경로를 --cli로 지정하세요."
LIST_UNAVAILABLE = "MFL 직원용 CLI에서 신청 내역을 확인하지 못했습니다. 직원 PC 연결을 확인하세요."
UNCONFIRMED = "신청 접수 여부를 확인하지 못했습니다. 다시 제출하기 전에 상태를 조회하세요."
FIELDS = ("id", "server_id", "state", "stage", "created_at")
CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")


def windows_prefix(path):
    # Read the installed Windows launcher's final command, without executing its batch body.
    try:
        line = path.read_text(encoding="utf-8").splitlines()[-1]
    except (OSError, UnicodeError, IndexError):
        line = ""
    match = re.fullmatch(r'"([^"]+)" -I -B "([^"]+)" %\*', line)
    if match:
        python, entry = map(Path, match.groups())
        if (python.is_absolute() and python.is_file() and entry.is_absolute()
                and entry.name == "mint_kit.py" and entry.is_file()):
            return [str(python), "-X", "utf8", "-I", "-B", str(entry)]
    raise ValueError("MFL 직원용 Windows mint 명령을 찾을 수 없습니다.")


def target_name(raw):
    _, parts, port = parse_address(raw)
    segments = [part for part in parts.path.split("/") if part]
    repo = (parts.hostname in CODE_HOSTS and len(segments) >= 2
            and (len(segments) == 2 or segments[2] in ("tree", "blob", "-")))
    if repo:
        if parts.hostname != "github.com":
            raise ValueError("저장소 자동 신청은 GitHub 주소를 사용합니다.")
        base = segments[1].removesuffix(".git")
    else:
        if port not in (None, 443, 8443):
            raise ValueError("MFL 원격 주소는 443 또는 8443 포트를 사용합니다.")
        labels = parts.hostname.split(".")
        while len(labels) > 2 and labels[0] in ("mcp", "www", "api"):
            labels.pop(0)
        base = "_".join(labels)
    return re.sub(r"[^A-Za-z0-9_]+", "_", base).strip("_")[:128] or "server"


def list_requests(prefix, name):
    document = json_result(call(prefix, ["request", "list", "--json"]), LIST_UNAVAILABLE)
    return [visible(row, FIELDS) for row in rows_at(document, "requests")
            if row.get("kind") == "서버 신청" and (name is None or row.get("server_id") == name)]


def show_request(prefix, number):
    if not re.fullmatch(r"[a-fA-F0-9-]{1,36}", number):
        raise ValueError("신청 번호나 목록에 표시된 번호 앞부분을 입력하세요.")
    row = json_result(
        call(prefix, ["request", "show", number, "--json"]), LIST_UNAVAILABLE,
    )
    if row.get("kind") != "서버 신청":
        raise ValueError("이 번호는 서버 도입 신청 번호가 아닙니다.")
    return visible(row, FIELDS)


def submit_request(prefix, address, purpose):
    output = call(prefix, ["server", "add", address, "--purpose=" + purpose, "--yes", "--json"], write=True)
    row = json_result(output, UNCONFIRMED).get("request")
    if not isinstance(row, dict) or not all(isinstance(row.get(key), str) and row[key]
                                           for key in ("id", "server_id", "state")):
        raise ValueError(UNCONFIRMED)
    return visible(row, FIELDS)



def main():
    parser = argparse.ArgumentParser(description="MINT for LiteLLM 직원 도입 신청")
    parser.add_argument("--cli", help="MFL 직원용 CLI 이름 또는 실행 파일 경로")
    modes = parser.add_subparsers(dest="action", required=True)
    submit = modes.add_parser("submit")
    submit.add_argument("--address", required=True)
    submit.add_argument("--purpose", required=True)
    status = modes.add_parser("status")
    target = status.add_mutually_exclusive_group()
    target.add_argument("--address")
    target.add_argument("--id")
    args = parser.parse_args()
    try:
        name = target_name(args.address) if args.address is not None else None
        purpose = validated_purpose(args.purpose) if args.action == "submit" else None
        prefix = cli_prefix(args.cli)
        if args.action == "submit":
            # The gateway matches the URL and identity. The CLI list only contains server names.
            report = {"request": submit_request(prefix, args.address.strip(), purpose)}
        elif args.id is not None:
            report = {"request": show_request(prefix, args.id)}
        else:
            rows = list_requests(prefix, name)
            report = {"requests": rows}
            if name is not None:
                report.update(matched_by="서버 이름", server_id=name)
        print(json.dumps(report, ensure_ascii=False))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
