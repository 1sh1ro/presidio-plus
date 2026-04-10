from presidio_analyzer.predefined_recognizers import ApiKeyRecognizer


def test_api_key_recognizer_detects_multiple_secret_types():
    recognizer = ApiKeyRecognizer()
    text = (
        "openai=sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 "
        "gh=ghp_abcdefghijklmnopqrstuvwxyzABCDE12345 "
        "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c "
        "dsn=postgresql://user:password@db.internal.example.com:5432/app"
    )

    results = recognizer.analyze(
        text=text,
        entities=["API_KEY", "ACCESS_TOKEN", "JWT_TOKEN", "CONNECTION_STRING"],
    )

    found_entities = {result.entity_type for result in results}
    assert "API_KEY" in found_entities
    assert "ACCESS_TOKEN" in found_entities
    assert "JWT_TOKEN" in found_entities
    assert "CONNECTION_STRING" in found_entities


def test_api_key_recognizer_detects_private_key_block():
    recognizer = ApiKeyRecognizer()
    text = (
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC...\n"
        "-----END PRIVATE KEY-----"
    )

    results = recognizer.analyze(text=text, entities=["PRIVATE_KEY"])

    assert len(results) == 1
    assert results[0].entity_type == "PRIVATE_KEY"


def test_api_key_recognizer_ignores_placeholder_secret():
    recognizer = ApiKeyRecognizer()
    text = "api_key=changeme"

    results = recognizer.analyze(text=text, entities=["API_KEY"])

    assert results == []


def test_api_key_recognizer_detects_namespaced_env_assignments():
    recognizer = ApiKeyRecognizer()
    text = (
        "AZURE_OPENAI_API_KEY=0123456789abcdef0123456789abcdef "
        "HF_TOKEN=hf_abcdefghijklmnopqrstuvwxyz123456 "
        "GITLAB_TOKEN=glpat-abcdefghijklmnopqrstuvwxyz1234"
    )

    results = recognizer.analyze(
        text=text,
        entities=["API_KEY", "ACCESS_TOKEN"],
    )

    matches = {
        (result.entity_type, text[result.start : result.end]) for result in results
    }

    assert ("API_KEY", "0123456789abcdef0123456789abcdef") in matches
    assert ("ACCESS_TOKEN", "hf_abcdefghijklmnopqrstuvwxyz123456") in matches
    assert ("ACCESS_TOKEN", "glpat-abcdefghijklmnopqrstuvwxyz1234") in matches


def test_api_key_recognizer_detects_ado_connection_string_assignment():
    recognizer = ApiKeyRecognizer()
    text = (
        "ConnectionString=Server=tcp:db.internal,1433;Database=foo;"
        "User ID=app;Password=SecretPass123!;Encrypt=true"
    )

    results = recognizer.analyze(text=text, entities=["CONNECTION_STRING"])

    assert len(results) == 1
    assert (
        text[results[0].start : results[0].end]
        == "Server=tcp:db.internal,1433;Database=foo;User ID=app;"
        "Password=SecretPass123!;Encrypt=true"
    )


def test_api_key_recognizer_detects_uuid_style_api_key_assignments():
    recognizer = ApiKeyRecognizer()
    text = "OPENAI_API_KEY='c1c6a1b3-7bcc-41f2-a2fa-64b21766706f'"

    results = recognizer.analyze(text=text, entities=["API_KEY"])

    assert len(results) == 1
    assert (
        text[results[0].start : results[0].end]
        == "c1c6a1b3-7bcc-41f2-a2fa-64b21766706f"
    )


def test_api_key_recognizer_detects_bearer_uuid_tokens():
    recognizer = ApiKeyRecognizer()
    text = "headers={'Authorization':'Bearer c1c6a1b3-7bcc-41f2-a2fa-64b21766706f'}"

    results = recognizer.analyze(text=text, entities=["ACCESS_TOKEN"])

    assert len(results) == 1
    assert (
        text[results[0].start : results[0].end]
        == "c1c6a1b3-7bcc-41f2-a2fa-64b21766706f"
    )


def test_api_key_recognizer_detects_cr_prefixed_api_key_assignments():
    recognizer = ApiKeyRecognizer()
    text = (
        'apiKey: '
        '"cr_5a119a10b5175ea40a52b36c646c77926a01675039f58c5af5e03c3b351ebbd9"'
    )

    results = recognizer.analyze(text=text, entities=["API_KEY"])

    assert len(results) == 1
    assert (
        text[results[0].start : results[0].end]
        == "cr_5a119a10b5175ea40a52b36c646c77926a01675039f58c5af5e03c3b351ebbd9"
    )


def test_api_key_recognizer_detects_escaped_json_api_key_assignments():
    recognizer = ApiKeyRecognizer()
    text = (
        '{\\"providers\\": {\\"openai\\": {\\"apiKey\\": '
        '\\"cr_5a119a10b5175ea40a52b36c646c77926a01675039f58c5af5e03c3b351ebbd9\\"}}}'
    )

    results = recognizer.analyze(text=text, entities=["API_KEY"])

    assert len(results) == 1
    assert (
        text[results[0].start : results[0].end]
        == "cr_5a119a10b5175ea40a52b36c646c77926a01675039f58c5af5e03c3b351ebbd9"
    )


def test_api_key_recognizer_detects_escaped_json_env_key_assignments():
    recognizer = ApiKeyRecognizer()
    text = (
        '{\\"OPENAI_API_KEY\\": '
        '\\"cr_5a119a10b5175ea40a52b36c646c77926a01675039f58c5af5e03c3b351ebbd9\\"}'
    )

    results = recognizer.analyze(text=text, entities=["API_KEY"])

    assert len(results) == 1
    assert (
        text[results[0].start : results[0].end]
        == "cr_5a119a10b5175ea40a52b36c646c77926a01675039f58c5af5e03c3b351ebbd9"
    )
