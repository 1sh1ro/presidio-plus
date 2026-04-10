from presidio_analyzer.predefined_recognizers import InternalProjectRecognizer


def test_internal_project_recognizer_detects_labeled_values():
    recognizer = InternalProjectRecognizer()
    text = "repo=atlas-core namespace:payments-risk"

    results = recognizer.analyze(text=text, entities=["INTERNAL_PROJECT"])
    matches = [text[result.start : result.end] for result in results]

    assert "atlas-core" in matches
    assert "payments-risk" in matches


def test_internal_project_recognizer_detects_issue_key_with_context():
    recognizer = InternalProjectRecognizer()
    text = "Please link this jira ticket ABC-1234 to the rollout."

    results = recognizer.analyze(text=text, entities=["INTERNAL_PROJECT"])

    assert len(results) == 1
    assert text[results[0].start : results[0].end] == "ABC-1234"


def test_internal_project_recognizer_detects_deny_list_terms():
    recognizer = InternalProjectRecognizer(deny_list=["phoenix"])
    text = "The phoenix migration is delayed."

    results = recognizer.analyze(text=text, entities=["INTERNAL_PROJECT"])

    assert len(results) == 1
    assert text[results[0].start : results[0].end].lower() == "phoenix"


def test_internal_project_recognizer_detects_labeled_app_identifier():
    recognizer = InternalProjectRecognizer()
    text = "app: cli_a945a73571f91bef (feishu)"

    results = recognizer.analyze(text=text, entities=["INTERNAL_PROJECT"])

    assert len(results) == 1
    assert text[results[0].start : results[0].end] == "cli_a945a73571f91bef"


def test_internal_project_recognizer_ignores_generic_code_values():
    recognizer = InternalProjectRecognizer()
    text = "\n".join(
        [
            "def initialize_runtime(runtime: Runtime, instance: pd.Series, dataset: str):",
            'app = FastAPI(title="MetaClaw Proxy")',
            "SERVICE='vefaas'",
            'repository = "https://github.com/All-Hands-AI/OpenHands"',
        ]
    )

    results = recognizer.analyze(text=text, entities=["INTERNAL_PROJECT"])

    assert results == []


def test_internal_project_recognizer_issue_key_requires_ticket_context_words():
    recognizer = InternalProjectRecognizer()
    text = (
        'export LANG="${LANG:-C.UTF-8}"\n'
        "# Apache License 2.0 lives at LICENSE-2\n"
        "Issue key (e.g., PROJ-123)\n"
        "Please link jira ticket ABC-1234 to the rollout."
    )

    results = recognizer.analyze(text=text, entities=["INTERNAL_PROJECT"])
    matches = [text[result.start : result.end] for result in results]

    assert matches == ["ABC-1234"]
