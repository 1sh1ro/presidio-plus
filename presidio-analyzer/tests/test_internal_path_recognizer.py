from presidio_analyzer.predefined_recognizers import InternalPathRecognizer


def test_internal_path_recognizer_detects_unix_path():
    recognizer = InternalPathRecognizer()
    text = "The workspace lives at /home/alice/company/repo/src/app.py"

    results = recognizer.analyze(text=text, entities=["INTERNAL_PATH"])

    assert len(results) == 1
    assert text[results[0].start : results[0].end] == "/home/alice/company/repo/src/app.py"


def test_internal_path_recognizer_detects_windows_path():
    recognizer = InternalPathRecognizer()
    text = r"Config path: C:\Users\alice\work\secret-repo\config\prod.yaml"

    results = recognizer.analyze(text=text, entities=["INTERNAL_PATH"])

    assert len(results) == 1
    assert text[results[0].start : results[0].end] == r"C:\Users\alice\work\secret-repo\config\prod.yaml"


def test_internal_path_recognizer_detects_root_and_vepfs_paths():
    recognizer = InternalPathRecognizer()
    text = "roots: /root/miniconda3 and /vePFS-Mindverse/user/root/private/miniconda3"

    results = recognizer.analyze(text=text, entities=["INTERNAL_PATH"])
    matches = [text[result.start : result.end] for result in results]

    assert "/root/miniconda3" in matches
    assert "/vePFS-Mindverse/user/root/private/miniconda3" in matches


def test_internal_path_recognizer_ignores_relative_repo_paths():
    recognizer = InternalPathRecognizer()
    text = "Files: demo_project/config.yaml mint-quickstart/quickstart/quickstart.py ./README.md"

    results = recognizer.analyze(text=text, entities=["INTERNAL_PATH"])

    assert results == []


def test_internal_path_recognizer_ignores_parent_relative_path():
    recognizer = InternalPathRecognizer()
    text = "Open ../../../../root/.bashrc before retrying."

    results = recognizer.analyze(text=text, entities=["INTERNAL_PATH"])

    assert results == []


def test_internal_path_recognizer_ignores_single_segment_slug():
    recognizer = InternalPathRecognizer()
    text = "GitHub repo slug volcengine/volcengine-python-sdk stays visible."

    results = recognizer.analyze(text=text, entities=["INTERNAL_PATH"])

    assert results == []


def test_internal_path_recognizer_ignores_url():
    recognizer = InternalPathRecognizer()
    text = "Visit https://example.com/home/alice/company/repo for docs."

    results = recognizer.analyze(text=text, entities=["INTERNAL_PATH"])

    assert results == []
