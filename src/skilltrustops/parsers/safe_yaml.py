"""Bounded YAML loading that rejects anchors, aliases, and deep nesting."""

from __future__ import annotations

import yaml

MAX_YAML_BYTES = 512 * 1024
MAX_YAML_DEPTH = 32
MAX_YAML_TOKENS = 20_000

_OPEN_TOKENS = (
    yaml.BlockMappingStartToken,
    yaml.FlowMappingStartToken,
    yaml.BlockSequenceStartToken,
    yaml.FlowSequenceStartToken,
)
_CLOSE_TOKENS = (
    yaml.BlockEndToken,
    yaml.FlowMappingEndToken,
    yaml.FlowSequenceEndToken,
)


def safe_yaml_load(
    text: str,
    *,
    max_bytes: int = MAX_YAML_BYTES,
    max_depth: int = MAX_YAML_DEPTH,
    max_tokens: int = MAX_YAML_TOKENS,
) -> object:
    """Parse YAML safely while blocking alias bombs and deep recursion."""
    if len(text.encode("utf-8")) > max_bytes:
        raise yaml.YAMLError(f"YAML input exceeds {max_bytes} byte limit.")

    depth = 0
    count = 0
    try:
        for token in yaml.scan(text, Loader=yaml.SafeLoader):
            count += 1
            if count > max_tokens:
                raise yaml.YAMLError("YAML input exceeds token complexity limit.")
            if isinstance(token, (yaml.AnchorToken, yaml.AliasToken)):
                raise yaml.YAMLError("YAML anchors and aliases are not permitted.")
            if isinstance(token, _OPEN_TOKENS):
                depth += 1
                if depth > max_depth:
                    raise yaml.YAMLError(
                        f"YAML nesting exceeds maximum depth of {max_depth}."
                    )
            elif isinstance(token, _CLOSE_TOKENS):
                depth = max(0, depth - 1)
        return yaml.safe_load(text)
    except RecursionError as exc:
        raise yaml.YAMLError("YAML input exceeded parser recursion limit.") from exc
