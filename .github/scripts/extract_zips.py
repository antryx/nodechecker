from pathlib import Path, PurePosixPath
from zipfile import ZipFile
import json
import os
import stat

ROOT = Path.cwd().resolve()


def safe_destination(member_name: str) -> Path:
    # ZIP paths use forward slashes. Reject absolute paths, traversal, and
    # Windows-style paths before writing anything to the checkout.
    normalized = member_name.replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute() or ".." in path.parts or (path.parts and ":" in path.parts[0]):
        raise ValueError(f"Unsafe path in ZIP: {member_name!r}")

    destination = ROOT.joinpath(*path.parts).resolve()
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
            if (ROOT / name).is_file() and (ROOT / name).resolve().is_relative_to(ROOT)
        )

    # Also allow manual/local use outside GitHub Actions.
    return sorted(
        path.resolve()
        for path in ROOT.rglob("*.zip")
        if ".git" not in path.relative_to(ROOT).parts
    )


def main() -> None:
    for archive in archives_to_extract():
        print(f"Extracting {archive.relative_to(ROOT)} into repository root")
        with ZipFile(archive) as zipped:
            members = zipped.infolist()
            parsed = [PurePosixPath(member.filename.replace("\\", "/")) for member in members]
            top_names = {path.parts[0] for path in parsed if path.parts}
            # Common ZIP convention: all project files live under one wrapper
            # directory. Strip that wrapper so its contents land at repo root.
            wrapper = None
            if len(top_names) == 1:
                candidate = next(iter(top_names))
                if all(
                    path.parts and path.parts[0] == candidate
                    and (len(path.parts) > 1 or member.is_dir())
                    for path, member in zip(parsed, members)
                ):
                    wrapper = candidate
                    print(f"Stripping top-level archive folder: {wrapper}/")

            for member, path in zip(members, parsed):
                parts = path.parts[1:] if wrapper and path.parts and path.parts[0] == wrapper else path.parts
                member_name = "/".join(parts)
                if not member_name:
                    continue
                destination = safe_destination(member_name)
                # Do not allow ZIP entries that represent symbolic links.
                if stat.S_ISLNK(member.external_attr >> 16):
                    raise ValueError(f"Symbolic links are not allowed in ZIP: {member.filename!r}")
                if member.is_dir():
                    destination.mkdir(parents=True, exist_ok=True)
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                with zipped.open(member) as source, destination.open("wb") as target:
                    target.write(source.read())


if __name__ == "__main__":
    main()
