"""How paths are shown to people: once, and as they would type them."""

import re
import shlex
from pathlib import Path


def display_path(path: str | Path, home: Path | None = None) -> str:
    """A path as people write it: `~/…` when it is under the home directory."""
    try:
        home = Path.home() if home is None else home
        return f"~/{Path(path).absolute().relative_to(home)}"
    except (ValueError, RuntimeError, OSError):
        return str(path)


_SHELL_SAFE = re.compile(r"^~/[A-Za-z0-9@%+=:,./_-]*$")


def shell_path(path: str | Path) -> str:
    """`path` for a command the user will paste: `~/…` when a shell would
    expand it as written, otherwise the full path, quoted."""
    shown = display_path(path)
    return shown if _SHELL_SAFE.match(shown) else shlex.quote(str(path))
