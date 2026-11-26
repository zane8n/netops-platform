"""Netrune desktop notification API."""

import sys
from netops_platform import desktop_notify as _implementation

globals().update({name: getattr(_implementation, name) for name in dir(_implementation) if not name.startswith("__")})
sys.modules[__name__] = _implementation
