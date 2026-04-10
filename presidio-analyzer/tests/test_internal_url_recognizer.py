from presidio_analyzer.predefined_recognizers import InternalUrlRecognizer


def test_internal_url_recognizer_detects_internal_domain_url():
    recognizer = InternalUrlRecognizer()
    text = (
        "Use https://mint.macaron.xin/ and https://studio.midreal.ai/ "
        "for the default endpoints."
    )

    results = recognizer.analyze(text=text, entities=["INTERNAL_URL"])
    matches = [text[result.start : result.end] for result in results]

    assert "https://mint.macaron.xin/" in matches
    assert "https://studio.midreal.ai/" in matches


def test_internal_url_recognizer_masks_company_repo_urls_by_default_case_insensitively():
    recognizer = InternalUrlRecognizer()
    text = (
        "pip install git+https://github.com/MindLab-Research/mindlab-toolkit.git "
        "and fetch https://api.github.com/repos/MINDLAB-RESEARCH/browser_use_reward/contents/.env.example?ref=lx_feature "
        "and pin git+https://github.com/MindLab-Research/mindlab-toolkit.git@756b6b1f0cc92e6224075afb83f670d2eae59d1f"
    )

    results = recognizer.analyze(text=text, entities=["INTERNAL_URL"])
    matches = [text[result.start : result.end] for result in results]

    assert "git+https://github.com/MindLab-Research/mindlab-toolkit.git" in matches
    assert (
        "https://api.github.com/repos/MINDLAB-RESEARCH/browser_use_reward/contents/.env.example?ref=lx_feature"
        in matches
    )
    assert (
        "git+https://github.com/MindLab-Research/mindlab-toolkit.git@756b6b1f0cc92e6224075afb83f670d2eae59d1f"
        in matches
    )


def test_internal_url_recognizer_ignores_unrelated_repo_urls_by_default():
    recognizer = InternalUrlRecognizer()
    text = (
        "pip install git+https://github.com/openai/openai-python.git "
        "and fetch https://api.github.com/repos/huggingface/transformers/contents/README.md"
    )

    results = recognizer.analyze(text=text, entities=["INTERNAL_URL"])

    assert results == []


def test_internal_url_recognizer_can_mask_unrelated_repo_urls_when_enabled():
    recognizer = InternalUrlRecognizer(mask_repo_urls=True)
    text = (
        "pip install git+https://github.com/openai/openai-python.git "
        "and fetch https://api.github.com/repos/huggingface/transformers/contents/README.md"
    )

    results = recognizer.analyze(text=text, entities=["INTERNAL_URL"])
    matches = [text[result.start : result.end] for result in results]

    assert "git+https://github.com/openai/openai-python.git" in matches
    assert "https://api.github.com/repos/huggingface/transformers/contents/README.md" in matches


def test_internal_url_recognizer_ignores_public_docs_urls():
    recognizer = InternalUrlRecognizer()
    text = (
        "Docs: https://www.volcengine.com/docs/6459/76491#ak-sk "
        "https://huggingface.co/settings/tokens "
        "https://docs.github.com/get-started/accessibility/keyboard-shortcuts "
        "https://www.midjourney.com/"
    )

    results = recognizer.analyze(text=text, entities=["INTERNAL_URL"])

    assert results == []


def test_internal_url_recognizer_ignores_relative_url_like_paths():
    recognizer = InternalUrlRecognizer()
    text = "Use /api/v1/chat, ./docs/setup.md and ../assets/logo.png as relative paths."

    results = recognizer.analyze(text=text, entities=["INTERNAL_URL"])

    assert results == []


def test_internal_url_recognizer_can_mask_all_urls_when_enabled():
    recognizer = InternalUrlRecognizer(mask_all_urls=True)
    text = (
        "Docs: https://www.volcengine.com/docs/6459/76491#ak-sk "
        "and https://huggingface.co/settings/tokens"
    )

    results = recognizer.analyze(text=text, entities=["INTERNAL_URL"])
    matches = [text[result.start : result.end] for result in results]

    assert "https://www.volcengine.com/docs/6459/76491#ak-sk" in matches
    assert "https://huggingface.co/settings/tokens" in matches
