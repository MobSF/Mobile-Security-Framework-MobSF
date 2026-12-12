# -*- coding: utf_8 -*-
"""Tool registry and argument validation for MobSF MCP."""
from mobsf.MobSF.views.mcp.tools_android import get_android_tools
from mobsf.MobSF.views.mcp.tools_ios_corellium import get_ios_corellium_tools
from mobsf.MobSF.views.mcp.tools_ios_device import get_ios_device_tools
from mobsf.MobSF.views.mcp.tools_static import get_static_tools

_ALL_SPECS = (
    get_static_tools()
    + get_android_tools()
    + get_ios_corellium_tools()
    + get_ios_device_tools()
)

TOOLS = {spec.name: spec for spec in _ALL_SPECS}


def get_tool(name):
    """Look up a ToolSpec by name."""
    return TOOLS.get(name)


def list_tools():
    """Return MCP tools/list entries for all registered tools."""
    return [spec.to_mcp_dict() for spec in _ALL_SPECS]


def _check_type(value, expected_type):
    """Check a JSON value against a JSON Schema primitive type."""
    if expected_type == 'string':
        return isinstance(value, str)
    if expected_type == 'integer':
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == 'boolean':
        return isinstance(value, bool)
    if expected_type == 'array':
        return isinstance(value, list)
    return True


def _validate_property(name, value, prop_schema):
    """Validate a single argument value against its property schema."""
    expected = prop_schema.get('type')
    if expected and not _check_type(value, expected):
        return f'Parameter "{name}" must be of type {expected}'
    enum_values = prop_schema.get('enum')
    if enum_values is not None and value not in enum_values:
        return f'Parameter "{name}" must be one of {enum_values}'
    if expected == 'array':
        item_type = prop_schema.get('items', {}).get('type')
        if item_type and not all(_check_type(v, item_type) for v in value):
            return f'Items in "{name}" must be of type {item_type}'
    return None


def validate_arguments(spec, arguments):
    """Validate MCP tool call arguments against ToolSpec.input_schema."""
    schema = spec.input_schema
    properties = schema.get('properties', {})
    for req in schema.get('required', ()):
        if req not in arguments or arguments[req] is None:
            return f'Missing required parameter: {req}'
    if schema.get('additionalProperties') is False:
        unknown = [k for k in arguments if k not in properties]
        if unknown:
            return f'Unknown parameter(s): {", ".join(sorted(unknown))}'
    for key, value in arguments.items():
        if value is None:
            continue
        prop_schema = properties.get(key)
        if prop_schema is None:
            continue
        err = _validate_property(key, value, prop_schema)
        if err:
            return err
    return None
