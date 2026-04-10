from pathlib import Path

from presidio_analyzer.recognizer_registry import RecognizerRegistryProvider


def test_internal_recognizers_config_loads_custom_internal_rules():
    this_path = Path(__file__).parent.absolute()
    conf_file = Path(
        this_path.parent,
        "presidio_analyzer",
        "conf",
        "internal_recognizers.yaml",
    )

    provider = RecognizerRegistryProvider(conf_file=conf_file)
    registry = provider.create_recognizer_registry()
    names = [recognizer.name for recognizer in registry.recognizers]

    assert "ApiKeyRecognizer" in names
    assert "InternalPathRecognizer" in names
    assert "InternalProjectRecognizer" in names
    assert "InternalUrlRecognizer" in names
    assert "LarkOpenIdRecognizer" in names

    custom_project_recognizer = next(
        recognizer for recognizer in registry.recognizers if recognizer.name == "Company internal project names"
    )
    assert "atlas-core" in custom_project_recognizer.deny_list
