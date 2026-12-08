"""Check release inputs without emitting their contents or filenames."""
import os
from pathlib import Path
import re
import sys

CREDENTIAL = re.compile(
    rb'BEGIN [A-Z ]*PRIVATE KEY|smt_[0-9a-f]{64}|ghp_[A-Za-z0-9]{30,}'
    rb'|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}'
    rb'|"d" *: *"[A-Za-z0-9_-]{40,}"'
)


def check(files):
    count = 0
    for path in files:
        count += 1
        if path.is_symlink() or not path.is_file():
            raise ValueError("scan input is missing or is not a regular file")
        with path.open("rb") as stream:
            for line in stream:
                if CREDENTIAL.search(line):
                    raise ValueError(f"possible credential in scan input {count}")
    if not count:
        raise ValueError("empty scan inventory")
    print(f"checked {count} files")


def tree_files(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("invalid source directory")

    def walk_error(error):
        raise error

    for parent, dirs, files in os.walk(root, onerror=walk_error):
        dirs.sort()
        if any((Path(parent) / name).is_symlink() for name in dirs):
            raise ValueError("unexpected directory link")
        for name in sorted(files):
            yield Path(parent) / name


if __name__ == "__main__":
    args = sys.argv[1:]
    try:
        if args[:1] == ["--tree"]:
            if len(args) != 2:
                raise ValueError("expected one source directory")
            check(tree_files(Path(args[1])))
        else:
            check(map(Path, args))
    except OSError:
        sys.exit("release scan could not read all inputs")
    except ValueError as error:
        sys.exit(str(error))
