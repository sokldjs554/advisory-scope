from pathlib import Path

import pytest
from pydantic import ValidationError

from ruleproof.data.fetch import fetch_file
from ruleproof.data.manifest import (
    ChecksumMismatch,
    FileSource,
    Manifest,
    load_manifest,
    sha256_of,
    verify_file,
)

REPO = Path(__file__).resolve().parents[1]


def _file_source(path: Path, **overrides: object) -> FileSource:
    fields: dict[str, object] = {
        "kind": "file",
        "name": "sample",
        "url": path.as_uri().replace("file://", "https://example.invalid"),
        "version": "v1",
        "sha256": sha256_of(path),
        "size": path.stat().st_size,
        "license": "Apache-2.0",
        "role": "test",
    }
    fields.update(overrides)
    return FileSource.model_validate(fields)


def test_repository_manifest_is_valid_and_fully_pinned() -> None:
    manifest = load_manifest(REPO / "data" / "sources.yml")
    assert manifest.sources, "manifest must not be empty"
    for source in manifest.sources:
        assert source.license, f"{source.name} has no license recorded"
        if source.kind == "file":
            # 움직이는 주소(latest, 브랜치 이름)를 고정 버전으로 착각하지 않게 한다.
            assert "/latest/" not in str(source.url)
            assert "/master/" not in str(source.url) and "/main/" not in str(source.url)


def test_verify_accepts_matching_file(tmp_path: Path) -> None:
    path = tmp_path / "a.bin"
    path.write_bytes(b"hello")
    verify_file(_file_source(path), path)


def test_verify_rejects_changed_content_of_same_size(tmp_path: Path) -> None:
    path = tmp_path / "a.bin"
    path.write_bytes(b"hello")
    source = _file_source(path)
    path.write_bytes(b"jello")
    with pytest.raises(ChecksumMismatch, match="sha256"):
        verify_file(source, path)


def test_verify_rejects_truncated_file(tmp_path: Path) -> None:
    path = tmp_path / "a.bin"
    path.write_bytes(b"hello")
    source = _file_source(path)
    path.write_bytes(b"hell")
    with pytest.raises(ChecksumMismatch, match="size"):
        verify_file(source, path)


def test_fetch_reuses_verified_cache_without_network(tmp_path: Path) -> None:
    # 주소는 존재하지 않는 호스트다. 캐시가 검증되면 네트워크에 가지 않아야 한다.
    cached = tmp_path / "sample" / "a.bin"
    cached.parent.mkdir()
    cached.write_bytes(b"hello")
    source = _file_source(cached, url="https://example.invalid/a.bin")
    assert fetch_file(source, tmp_path) == cached


def test_manifest_rejects_duplicate_names(tmp_path: Path) -> None:
    path = tmp_path / "a.bin"
    path.write_bytes(b"x")
    entry = _file_source(path).model_dump(mode="json")
    with pytest.raises(ValidationError, match="duplicate"):
        Manifest.model_validate({"verified_on": "2026-12-25", "sources": [entry, entry]})


def test_manifest_rejects_unpinned_git_ref() -> None:
    entry = {
        "kind": "git",
        "name": "sigma",
        "url": "https://github.com/SigmaHQ/sigma",
        "commit": "master",
        "license": "DRL-1.1",
        "role": "rules",
    }
    with pytest.raises(ValidationError):
        Manifest.model_validate({"verified_on": "2026-12-25", "sources": [entry]})


def test_manifest_rejects_name_that_could_escape_cache() -> None:
    entry = {
        "kind": "git",
        "name": "../outside",
        "url": "https://github.com/SigmaHQ/sigma",
        "commit": "7e5653f48a85fd2e12f79f2ead7451776e49dce0",
        "license": "DRL-1.1",
        "role": "rules",
    }
    with pytest.raises(ValidationError, match="safe file name"):
        Manifest.model_validate({"verified_on": "2026-12-25", "sources": [entry]})
