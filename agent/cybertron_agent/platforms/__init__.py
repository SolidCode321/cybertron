"""OS-specific constants and helpers. ``current`` is the module for the running OS.

Every module imports cleanly on every OS (OS-only calls happen inside functions), so all of
them are unit-tested everywhere. Linux keeps its nftables/proc code in respond.py/execwatch.py.
"""

from __future__ import annotations

import sys

from cybertron_agent.platforms import darwin, linux, windows

current = windows if sys.platform == "win32" else darwin if sys.platform == "darwin" else linux
IS_LINUX = current is linux
