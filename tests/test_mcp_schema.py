from eightgates.integrations.mcp import unsupported_keywords, validate_arguments

SCHEMA = {
    "type": "object",
    "properties": {
        "query": {"type": "string", "minLength": 1, "maxLength": 10},
        "limit": {"type": "integer", "minimum": 1, "maximum": 5},
        "mode": {"enum": ["fast", "deep"]},
        "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
    },
    "required": ["query"],
    "additionalProperties": False,
}


def test_valid_arguments_pass():
    assert validate_arguments(SCHEMA, {"query": "cats", "limit": 3, "mode": "fast", "tags": ["a"]}) == []


def test_missing_required_property():
    assert any("missing required" in e for e in validate_arguments(SCHEMA, {}))


def test_wrong_types_are_rejected_including_bool_as_integer():
    assert validate_arguments(SCHEMA, {"query": 5})
    assert validate_arguments(SCHEMA, {"query": "x", "limit": True})  # bool is not an integer
    assert validate_arguments(SCHEMA, {"query": "x", "limit": "3"})


def test_unexpected_properties_are_rejected_when_additional_properties_is_false():
    errors = validate_arguments(SCHEMA, {"query": "x", "admin": True})
    assert any("unexpected" in e for e in errors)


def test_bounds_enum_and_items():
    assert validate_arguments(SCHEMA, {"query": "x", "limit": 9})
    assert validate_arguments(SCHEMA, {"query": ""})
    assert validate_arguments(SCHEMA, {"query": "x" * 11})
    assert validate_arguments(SCHEMA, {"query": "x", "mode": "other"})
    assert validate_arguments(SCHEMA, {"query": "x", "tags": ["a", "b", "c"]})
    assert validate_arguments(SCHEMA, {"query": "x", "tags": [1]})


def test_error_messages_never_echo_argument_values():
    secret = "AKIAABCDEFGHIJKLMNOP"
    errors = validate_arguments(SCHEMA, {"query": secret * 3, "mode": secret})
    assert errors and all(secret not in e for e in errors)


def test_unknown_property_names_are_truncated_in_errors():
    errors = validate_arguments(SCHEMA, {"query": "x", "z" * 500: 1})
    assert errors and max(len(e) for e in errors) < 200


def test_boolean_schemas():
    assert validate_arguments(True, {"anything": 1}) == []
    assert validate_arguments(False, {"anything": 1})


def test_unsupported_keywords_are_reported_but_annotations_are_not():
    schema = {
        "type": "object",
        "title": "t",
        "description": "d",
        "properties": {"a": {"oneOf": [{"type": "string"}], "x-custom": 1}, "b": {"pattern": "^a"}},
        "$defs": {},
    }
    assert unsupported_keywords(schema) == ["$defs", "oneOf", "pattern"]


def test_fully_supported_schema_reports_nothing():
    assert unsupported_keywords(SCHEMA) == []
