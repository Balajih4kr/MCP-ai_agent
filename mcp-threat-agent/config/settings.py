"""
config/settings.py
──────────────────
Loads and validates configuration from config.yaml,
with environment-variable substitution for secrets.
"""

from __future__ import annotations

import logging
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict

import yaml

logger = logging.getLogger(__name__)

_ENV_PATTERN = re.compile(r"\$\{([^}]+)\}")

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = BASE_DIR / "config" / "config.yaml"


def _substitute_env_vars(obj: Any) -> Any:
    """Recursively replace ${VAR} placeholders with environment values."""
    if isinstance(obj, str):
        def _replace(match: re.Match) -> str:
            var = match.group(1)
            value = os.environ.get(var, "")
            if not value:
                logger.warning("Environment variable '%s' is not set.", var)
            return value
        return _ENV_PATTERN.sub(_replace, obj)
    if isinstance(obj, dict):
        return {k: _substitute_env_vars(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_substitute_env_vars(item) for item in obj]
    return obj


@lru_cache(maxsize=1)
def get_settings() -> Dict[str, Any]:
    """Load, substitute and cache the configuration dict."""
    if not CONFIG_PATH.exists():
        raise FileNotFoundError(f"Configuration file not found: {CONFIG_PATH}")

    with open(CONFIG_PATH, "r") as fh:
        raw = yaml.safe_load(fh)

    config = _substitute_env_vars(raw)
    logger.info("Configuration loaded from %s", CONFIG_PATH)
    return config


def get(section: str, *keys: str, default: Any = None) -> Any:
    """Convenience accessor: get(section, key, subkey, ...)."""
    node: Any = get_settings().get(section, {})
    for key in keys:
        if not isinstance(node, dict):
            return default
        node = node.get(key, default)
    return node
