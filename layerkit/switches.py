"""Layer switches, as /operator writes them (specs/00-shared-contract.md, section 3)."""
from pathlib import Path

FILE_NAME = "disable_layers.env"


def is_off(layer: str, state_dir: str) -> bool:
    """True if `layer` is listed in DISABLE_LAYERS. No file, or one that cannot be read, means every layer is on.

    Read again on every call, so a switch takes effect on the next request. Matches TwinApi._switched_off.
    """
    try:
        text = (Path(state_dir) / FILE_NAME).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return any(layer in (name.strip() for name in line.partition("=")[2].split(","))
               for line in text.splitlines() if line.startswith("DISABLE_LAYERS="))
