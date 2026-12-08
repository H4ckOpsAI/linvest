"""Pin operator-selected local paths before entering the evidence boundary."""

import os
from collections.abc import Iterator
from contextlib import contextmanager

from .contract import Budget, Limits, require
from .filesystem import check_parent, check_platform, read_regular


@contextmanager
def selected_parent(path: str) -> Iterator[tuple[int, str]]:
    """Pin the parent without following symlinks, starting at root or cwd."""
    components = path.split("/")
    name = components.pop()
    require(
        name not in ("", ".", "..") and ".." not in components and "\0" not in path,
        "path.syntax",
    )
    check_platform()
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open("/" if path.startswith("/") else ".", flags)
    try:
        for component in components:
            if component in ("", "."):
                continue
            child = os.open(component, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        yield parent, name
    finally:
        os.close(parent)


def read_selected(path: str, limits: Limits) -> bytes:
    with selected_parent(path) as (parent, name):
        check_parent(parent)
        data, _ = read_regular(parent, name, Budget(limits))
    return data
