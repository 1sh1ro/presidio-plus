from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig, RecognizerResult
from presidio_anonymizer.operators import StableAlias


def test_stable_alias_operator_returns_deterministic_alias():
    operator = StableAlias()
    params = {"entity_type": "INTERNAL_PROJECT", "prefix": "PROJECT", "salt": "demo"}

    first = operator.operate("atlas-core", params)
    second = operator.operate("atlas-core", params)

    assert first == second
    assert first.startswith("<PROJECT_")


def test_stable_alias_operator_is_available_in_anonymizer_engine():
    engine = AnonymizerEngine()
    text = "Project atlas-core is deployed."
    analyzer_results = [
        RecognizerResult(
            entity_type="INTERNAL_PROJECT",
            start=8,
            end=18,
            score=0.9,
        )
    ]

    result = engine.anonymize(
        text=text,
        analyzer_results=analyzer_results,
        operators={
            "INTERNAL_PROJECT": OperatorConfig(
                "stable_alias",
                {"prefix": "PROJECT", "salt": "demo", "alias_length": 8},
            )
        },
    )

    assert result.text.startswith("Project <PROJECT_")
