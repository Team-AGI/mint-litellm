"""저장소 주소에서 원본, 저장소, 지정한 판과 하위 폴더를 구분한다."""

import hashlib
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")


def valid_path(path: str) -> bool:
    return (
        bool(path)
        and len(path) <= 1024
        and all(
            part not in (".", "..") and re.fullmatch(r"[A-Za-z0-9._-]{1,255}", part)
            for part in path.split("/")
        )
    )


@dataclass(frozen=True)
class Repository:
    source_url: str
    git: str
    owner: str
    repo: str
    branch: str
    subdirectory: str

    @classmethod
    def parse(cls, url: str) -> "Repository":
        parts = urlsplit(url)
        if (
            len(url) > 2048
            or parts.scheme != "https"
            or parts.netloc.lower() not in CODE_HOSTS
            or any(c in url for c in "?#\\")
            or any(c.isspace() or ord(c) < 32 for c in url)
        ):
            raise ValueError("invalid repository address")
        owner, repo, *tail = parts.path.removeprefix("/").rstrip("/").split("/")
        repo = repo.removesuffix(".git")
        if not all(valid_path(x) and len(x) <= 100 for x in (owner, repo)):
            raise ValueError("invalid repository name")
        branch = subdirectory = ""
        if tail[:1] == ["-"]:
            tail = tail[1:]
        if tail:
            if len(tail) < 2 or tail[0] not in ("tree", "blob"):
                raise ValueError("missing branch")
            branch = unquote(tail[1])
            path = tail[2:]
            if not valid_path(branch) or (path and not valid_path("/".join(path))):
                raise ValueError("invalid repository path")
            if tail[0] == "blob":
                if not path:
                    raise ValueError("missing file")
                path.pop()
            subdirectory = "/".join(path)
        return cls(
            url, f"https://{parts.hostname}/{owner}/{repo}", owner, repo, branch, subdirectory
        )

    def server_id(self) -> str:
        base = re.sub(r"[^A-Za-z0-9_]+", "_", self.repo).strip("_") or "mcp"
        if not self.branch:
            return base
        # 같은 마지막 폴더 이름, 하이픈·밑줄 치환, 긴 경로도 서로 다른 서버가 된다.
        slug = re.sub(r"[^A-Za-z0-9_]+", "_", self.subdirectory or self.branch).strip("_")
        digest = hashlib.sha256(self.source_url.rstrip("/").encode()).hexdigest()
        return f"{base}_{slug}"[:115] + "_" + digest[:12]

    def fields(self) -> dict:
        fields = {"source_url": self.source_url} if self.source_url != self.git else {}
        if self.branch:
            fields["branch"] = self.branch
        if self.subdirectory:
            fields["subdirectory"] = self.subdirectory
        return fields
