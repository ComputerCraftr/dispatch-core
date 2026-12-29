# SPDX-License-Identifier: BSD-3-Clause
"""Optional, side-effect-free agent profile preflight for user setup."""

from pathlib import Path

from .agent_profile import AgentProfile, load_profile


def validate_profile(path: Path) -> AgentProfile:
    """Validate explicit target and trusted executable; do not launch or install it."""
    return load_profile(path)
