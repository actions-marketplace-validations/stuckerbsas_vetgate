"""Default thresholds: the single source of truth for every language pack, repo.py and config.py.

Override per repo in `.vetgate.toml` under `[thresholds]` (keys = the names below). Docs that quote a default
(README, docs/rules/*.md, docs/vetgate.example.toml) must match these values; tests/test_config.py checks the
example file.
"""

DEFAULTS = {
    "overlong_method_lines": 80,       # OVERLONG_METHOD (quality): own body lines of one function / method
    "overlong_file_lines": 500,        # OVERLONG_FILE (quality): lines in one source file
    "max_nesting_depth": 4,            # DEEP_NESTING (quality): control-flow levels allowed in one function
    "max_cyclomatic_complexity": 15,   # HIGH_COMPLEXITY (quality): cyclomatic complexity allowed in one function
    "grab_bag_max": 15,                # HELPER_GRAB_BAG (quality, repo-level): helpers per utils file / class
}

# Removed keys still accepted with a warning (value ignored).
DEPRECATED = {
    "overlong_method_branches": "OVERLONG_METHOD now checks only line count; branch density is "
                                "HIGH_COMPLEXITY (max_cyclomatic_complexity)",
}

# Fixed (not configurable): DUPLICATE_HELPER needs a body of at least this many lines and tokens.
MIN_DUP_LINES = 8
MIN_DUP_TOKENS = 60


def get(thresholds: dict | None, key: str) -> int:
    """Configured value for `key`, else the default."""
    value = (thresholds or {}).get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else DEFAULTS[key]
