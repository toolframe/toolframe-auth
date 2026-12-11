from toolframe_auth.plugin import plugin


def test_public_environment_fields():
    properties = plugin.config_schema["properties"]
    assert {
        name: field["type"]
        for name, field in properties.items()
        if field.get("x-toolframe-env") is True
    } == {
        "identity_provider": "string",
        "session_idle_seconds": "integer",
        "session_max_seconds": "integer",
    }
