"""설치 스크립트(curl … | sh): 터미널이 없어도 설치를 이어 간다."""

import shutil
import subprocess

import pytest

from mint_litellm.control import kit_codes

SETSID = shutil.which("setsid")


def _tty_line() -> str:
    return next(line for line in kit_codes.SH.splitlines() if line.startswith("in=/dev/null"))


@pytest.mark.skipif(SETSID is None or shutil.which("sh") is None, reason="Linux 셸이 필요하다")
def test_without_a_terminal_the_installer_reads_nothing_instead_of_failing():
    # 비대화형 SSH·자동 배포: /dev/tty는 읽기 권한은 있어도 열리지 않는다(제어 터미널 없음).
    # 예전 검사([ -r /dev/tty ])는 이를 터미널로 보고 「cannot open /dev/tty」로 끝났다.
    out = subprocess.run([SETSID, "sh", "-c", _tty_line() + '; echo "$in"'],
                         stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
    assert out.returncode == 0 and out.stdout.strip() == "/dev/null"
