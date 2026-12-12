"""Immutable CLI settings with explicit, bounded input layers."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, fields, replace
from typing import Literal

from .cli_paths import read_selected
from .contract import DEFAULT_LIMITS, Budget, Limits, Rejected, decode, require

OutputFormat = Literal["human", "json"]
LIMIT_NAMES = tuple(field.name for field in fields(Limits))
_CONFIG_LIMITS = Limits(metadata_bytes=4096, depth=2, nodes=64, string_chars=64)


@dataclass(frozen=True, slots=True)
class Config:
    output: OutputFormat = "human"
    limits: Limits = DEFAULT_LIMITS

    def __post_init__(self) -> None:
        require(self.output in ("human", "json"), "config.output")
        require(isinstance(self.limits, Limits), "config.limits")


def _layer(config: Config, values: Mapping[str, object]) -> Config:
    require(values.keys() <= {"output", "limits"}, "config.unknown_field")
    output = values.get("output", config.output)
    if output != "human" and output != "json":
        raise Rejected("config.output")
    limits = values.get("limits", {})
    if not isinstance(limits, dict):
        raise Rejected("config.limits")
    require(limits.keys() <= set(LIMIT_NAMES), "config.unknown_limit")
    try:
        return Config(output, replace(config.limits, **limits))
    except ValueError as error:
        # Limits raises with the fixed dataclass field name.
        raise Rejected("config.limit_value", str(error)) from None


def _text_layer(output: str | None, limits: Mapping[str, str]) -> dict[str, object]:
    integers: dict[str, int] = {}
    for name, value in limits.items():
        require(
            re.fullmatch(r"[0-9]{1,9}", value) is not None, "config.limit_value", name
        )
        integers[name] = int(value)
    layer: dict[str, object] = {"limits": integers}
    if output is not None:
        layer["output"] = output
    return layer


def load_config(
    environ: Mapping[str, str],
    *,
    path: str | None,
    output: str | None,
    limits: Mapping[str, str],
    defaults: Limits = DEFAULT_LIMITS,
) -> Config:
    env_limits = {}
    for name in LIMIT_NAMES:
        key = "LINVEST_LIMIT_" + name.upper()
        if key in environ:
            env_limits[name] = environ[key]
    config = _layer(
        Config(limits=defaults), _text_layer(environ.get("LINVEST_OUTPUT"), env_limits)
    )
    if path is not None:
        data = read_selected(path, _CONFIG_LIMITS)
        doc = decode(data, Budget(_CONFIG_LIMITS))
        version = doc.pop("version", None)
        require(type(version) is int and version == 1, "config.version")
        config = _layer(config, doc)
    return _layer(config, _text_layer(output, limits))
