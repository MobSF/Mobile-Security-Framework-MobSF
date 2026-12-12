# -*- coding: utf_8 -*-
"""Tool specification data structures for MobSF MCP."""
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class ToolSpec:
    """Specification mapping an MCP tool to a MobSF REST API view."""

    name: str
    description: str
    endpoint: str
    method: str
    view: Callable[..., Any]
    input_schema: dict[str, Any]
    annotations: dict[str, bool] = field(default_factory=dict)
    list_params: tuple[str, ...] = ()
    file_upload: bool = False
    streaming: bool = False

    def to_mcp_dict(self) -> dict[str, Any]:
        """Serialize ToolSpec to MCP tools/list format."""
        result = {
            'name': self.name,
            'description': self.description,
            'inputSchema': self.input_schema,
        }
        if self.annotations:
            result['annotations'] = self.annotations
        return result


def build_schema(properties=None, required=None):
    """Build a strict JSON Schema object for tool inputs."""
    schema = {
        'type': 'object',
        'properties': properties or {},
        'additionalProperties': False,
    }
    if required:
        schema['required'] = list(required)
    return schema


def read_only_annotations():
    """Annotations for read-only, non-destructive tools."""
    return {
        'readOnlyHint': True,
        'destructiveHint': False,
        'idempotentHint': True,
        'openWorldHint': False,
    }


def write_annotations(idempotent=False, open_world=False):
    """Annotations for state-modifying, non-destructive tools."""
    return {
        'readOnlyHint': False,
        'destructiveHint': False,
        'idempotentHint': idempotent,
        'openWorldHint': open_world,
    }


def destructive_annotations(open_world=False):
    """Annotations for destructive or command-execution tools."""
    return {
        'readOnlyHint': False,
        'destructiveHint': True,
        'idempotentHint': False,
        'openWorldHint': open_world,
    }
