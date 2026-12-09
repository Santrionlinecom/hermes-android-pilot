"""Test harness only: make the Hermes Agent source tree importable when it is available.

Some Hermes installs expose the ``gateway`` package to the venv but not every top-level
module it imports (e.g. ``hermes_dir_acl``), so ``import gateway.status`` in the identity
tests fails with ModuleNotFoundError unless ``PYTHONPATH`` points at the Hermes checkout.
This adds that checkout's root to ``sys.path``. It never imports Hermes itself and does not
change plugin behaviour; if no checkout is found, nothing is changed.

Lookup order: ``$HERMES_AGENT_DIR``, the directory that holds the importable ``gateway``
package, then ``~/.hermes/hermes-agent``.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path


def _candidates():
    env = os.environ.get("HERMES_AGENT_DIR")
    if env:
        yield Path(env).expanduser()
    try:
        spec = importlib.util.find_spec("gateway")  # locates without executing the package
    except (ImportError, ValueError):
        spec = None
    for loc in (getattr(spec, "submodule_search_locations", None) or []):
        yield Path(loc).parent
    yield Path.home() / ".hermes" / "hermes-agent"


def _hermes_root():
    for root in _candidates():
        if (root / "gateway" / "status.py").is_file() and (root / "hermes_constants.py").is_file():
            return root.resolve()
    return None


_ROOT = _hermes_root()
if _ROOT is not None and str(_ROOT) not in sys.path:
    sys.path.append(str(_ROOT))
