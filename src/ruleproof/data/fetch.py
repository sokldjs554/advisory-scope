"""목록에 있는 자료를 받아 `data/cache/`에 두고 해시를 검증한다.

python -m ruleproof.data.fetch --list
python -m ruleproof.data.fetch evtx-sigma-checker baseline-win7-x86
"""

import argparse
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

from ruleproof.data.manifest import (
    ChecksumMismatch,
    FileSource,
    GitSource,
    Manifest,
    load_manifest,
    verify_file,
)

DEFAULT_MANIFEST = Path("data/sources.yml")
DEFAULT_CACHE = Path("data/cache")


def fetch_file(source: FileSource, cache: Path) -> Path:
    target = cache / source.name / Path(str(source.url)).name
    if target.exists():
        try:
            verify_file(source, target)
            return target
        except ChecksumMismatch:
            target.unlink()
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_suffix(target.suffix + ".part")
    with urllib.request.urlopen(str(source.url), timeout=120) as resp, partial.open("wb") as fh:
        while chunk := resp.read(1 << 20):
            fh.write(chunk)
    try:
        verify_file(source, partial)
    except ChecksumMismatch:
        partial.unlink()
        raise
    partial.rename(target)
    return target


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    # 큰 LFS 파일은 받지 않는다. 필요한 파일은 목록에 따로 적어 해시로 검증한다.
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1"}
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, env=env)


def _head(repo: Path) -> str | None:
    result = _git(["rev-parse", "--verify", "-q", "HEAD"], repo)
    return result.stdout.strip() if result.returncode == 0 else None


def fetch_git(source: GitSource, cache: Path) -> Path:
    """고정된 커밋 하나만 받아 체크아웃한다."""
    target = cache / source.name
    if not (target / ".git").exists():
        target.mkdir(parents=True, exist_ok=True)
        _git(["init", "-q"], target).check_returncode()
        _git(["remote", "add", "origin", str(source.url)], target).check_returncode()
    if _head(target) == source.commit:
        return target
    _git(["fetch", "-q", "--depth", "1", "origin", source.commit], target).check_returncode()
    _git(["checkout", "-q", "--detach", "FETCH_HEAD"], target).check_returncode()
    head = _head(target)
    if head != source.commit:
        raise ChecksumMismatch(f"{source.name}: HEAD {head} != pinned {source.commit}")
    return target


def fetch(manifest: Manifest, names: list[str], cache: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for name in names:
        source = manifest.get(name)
        out[name] = (
            fetch_git(source, cache) if isinstance(source, GitSource) else fetch_file(source, cache)
        )
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("names", nargs="*", help="받을 자료 이름 (생략하면 --list와 같다)")
    parser.add_argument("--list", action="store_true", help="자료 목록만 출력")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args(argv)

    manifest = load_manifest(args.manifest)
    if args.list or not args.names:
        for source in manifest.sources:
            print(f"{source.name:32s} {source.kind:5s} {source.license:12s} {source.role}")
        return 0
    try:
        for name, path in fetch(manifest, args.names, args.cache).items():
            print(f"ok  {name} -> {path}")
    except KeyError as exc:
        print(f"unknown source: {exc}", file=sys.stderr)
        return 2
    except ChecksumMismatch as exc:
        print(f"REJECTED {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
