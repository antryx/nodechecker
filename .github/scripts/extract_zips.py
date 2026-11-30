from pathlib import Path, PurePosixPath
from zipfile import ZipFile
import json
import os
import stat

ROOT = Path.cwd().resolve()
MAX_ZIP_MEMBERS = 20_000
MAX_MEMBER_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
COPY_CHUNK_BYTES = 64 * 1024
# 发布包是下载产物，不能自动展开回仓库（尤其不能恢复已删除的根目录 EXE）。
RELEASE_ARCHIVE = ROOT / "node-checker-windows.zip"


def safe_member_parts(member_name: str) -> tuple[str, ...]:
    # Validate the original name before wrapper-folder stripping. Otherwise a
    # common prefix such as "../" could accidentally hide traversal.
    normalized = member_name.replace("\\", "/")
    path = PurePosixPath(normalized)
    if (
        not normalized
        or "\x00" in normalized
        or path.is_absolute()
        or ".." in path.parts
        or (path.parts and ":" in path.parts[0])
        or not path.parts
    ):
        raise ValueError(f"Unsafe path in ZIP: {member_name!r}")
    return path.parts


def safe_destination(parts: tuple[str, ...], member_name: str) -> Path:
    if not parts:
        raise ValueError(f"Empty path in ZIP: {member_name!r}")
    # Keep Git internals and this privileged workflow out of ZIP-controlled writes.
    if parts[0].casefold() in {".git", ".github"}:
        raise ValueError(f"ZIP may not write into repository metadata or workflows: {member_name!r}")

    destination = ROOT.joinpath(*parts).resolve()
    if not destination.is_relative_to(ROOT):
        raise ValueError(f"Unsafe path in ZIP: {member_name!r}")
    return destination


def archives_to_extract() -> list[Path]:
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if event_path and Path(event_path).is_file():
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
        changed = {
            name
            for commit in event.get("commits", [])
            for name in commit.get("added", []) + commit.get("modified", [])
            if name.lower().endswith(".zip")
        }
        return sorted(
            (ROOT / name).resolve()
            for name in changed
            if (ROOT / name).is_file()
            and (ROOT / name).resolve().is_relative_to(ROOT)
            and (ROOT / name).resolve() != RELEASE_ARCHIVE
        )

    # Also allow manual/local use outside GitHub Actions.
    return sorted(
        path.resolve()
        for path in ROOT.rglob("*")
        if path.is_file()
        and path.suffix.lower() == ".zip"
        and ".git" not in path.relative_to(ROOT).parts
        and path.resolve() != RELEASE_ARCHIVE
    )


def main() -> None:
    for archive in archives_to_extract():
        if not archive.is_relative_to(ROOT):
            raise ValueError(f"ZIP must be inside the repository: {archive}")
        print(f"Extracting {archive.relative_to(ROOT)} into repository root")

        with ZipFile(archive) as zipped:
            members = zipped.infolist()
            if len(members) > MAX_ZIP_MEMBERS:
                raise ValueError(f"ZIP contains too many entries (limit {MAX_ZIP_MEMBERS})")
            if any(member.file_size > MAX_MEMBER_BYTES for member in members):
                raise ValueError(f"ZIP contains a file larger than {MAX_MEMBER_BYTES // (1024 * 1024)} MiB")
            declared_total = sum(member.file_size for member in members)
            if declared_total > MAX_TOTAL_BYTES:
                raise ValueError(f"ZIP expands beyond {MAX_TOTAL_BYTES // (1024 * 1024)} MiB")

            parsed = [safe_member_parts(member.filename) for member in members]
            top_names = {parts[0] for parts in parsed}
            # Common ZIP convention: all project files live under one wrapper
            # directory. Strip that wrapper so its contents land at repo root.
            wrapper = None
            if len(top_names) == 1:
                candidate = next(iter(top_names))
                if candidate.casefold() not in {".git", ".github"} and all(
                    parts[0] == candidate and (len(parts) > 1 or member.is_dir())
                    for parts, member in zip(parsed, members)
                ):
                    wrapper = candidate
                    print(f"Stripping top-level archive folder: {wrapper}/")

            targets: set[str] = set()
            copied_total = 0
            for member, original_parts in zip(members, parsed):
                parts = original_parts[1:] if wrapper else original_parts
                if not parts:
                    continue
                member_name = "/".join(parts)
                destination = safe_destination(parts, member.filename)
                target_key = member_name.casefold()
                if target_key in targets:
                    raise ValueError(f"ZIP contains duplicate/case-colliding paths: {member_name!r}")
                targets.add(target_key)

                # Do not allow ZIP entries that represent symbolic links.
                if stat.S_ISLNK(member.external_attr >> 16):
                    raise ValueError(f"Symbolic links are not allowed in ZIP: {member.filename!r}")
                if member.is_dir():
                    destination.mkdir(parents=True, exist_ok=True)
                    continue
                if destination == archive:
                    raise ValueError("ZIP may not overwrite itself")

                if destination.exists() or destination.is_symlink():
                    print(f"Skipping existing file: {member_name}")
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                copied = 0
                with zipped.open(member) as source, destination.open("wb") as target:
                    while chunk := source.read(COPY_CHUNK_BYTES):
                        copied += len(chunk)
                        copied_total += len(chunk)
                        if copied > MAX_MEMBER_BYTES or copied_total > MAX_TOTAL_BYTES:
                            raise ValueError("ZIP exceeded its extraction size limit")
                        target.write(chunk)
                if copied != member.file_size:
                    raise ValueError(f"ZIP entry size mismatch: {member.filename!r}")


if __name__ == "__main__":
    main()
