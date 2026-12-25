"""외부 자료 목록(`data/sources.yml`)을 읽고 검증한다.

자료 자체는 저장소에 넣지 않는다. 목록에는 주소, 고정된 버전, 내용 해시,
라이선스만 두고, 받아 온 파일은 해시가 맞을 때만 쓴다.
"""

import hashlib
import re
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, Field, HttpUrl, model_validator

Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
GitCommit = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]


class GitSource(BaseModel):
    kind: Literal["git"]
    name: str
    url: HttpUrl
    commit: GitCommit
    license: str
    role: str
    notes: str | None = None


class FileSource(BaseModel):
    kind: Literal["file"]
    name: str
    url: HttpUrl
    version: str
    sha256: Sha256
    size: int = Field(gt=0)
    license: str
    role: str
    notes: str | None = None


class Manifest(BaseModel):
    verified_on: str
    sources: list[Annotated[GitSource | FileSource, Field(discriminator="kind")]]

    @model_validator(mode="after")
    def _unique_names(self) -> "Manifest":
        names = [s.name for s in self.sources]
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            raise ValueError(f"duplicate source names: {dupes}")
        for name in names:
            if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name):
                raise ValueError(f"source name must be a safe file name: {name!r}")
        return self

    def get(self, name: str) -> GitSource | FileSource:
        for source in self.sources:
            if source.name == name:
                return source
        raise KeyError(name)


def load_manifest(path: Path) -> Manifest:
    return Manifest.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class ChecksumMismatch(RuntimeError):
    pass


def verify_file(source: FileSource, path: Path) -> None:
    """파일의 크기와 해시가 목록과 다르면 예외를 낸다."""
    size = path.stat().st_size
    if size != source.size:
        raise ChecksumMismatch(f"{source.name}: size {size} != expected {source.size}")
    actual = sha256_of(path)
    if actual != source.sha256:
        raise ChecksumMismatch(f"{source.name}: sha256 {actual} != expected {source.sha256}")
