from presidio_analyzer.predefined_recognizers import LarkOpenIdRecognizer


def test_lark_open_id_recognizer_detects_open_id():
    recognizer = LarkOpenIdRecognizer()
    text = (
        'token found for user "刘翔" '
        "(ou_cf31adb1a7b4b8635d13eea623deb99c)"
    )

    results = recognizer.analyze(text=text, entities=["LARK_OPEN_ID"])

    assert len(results) == 1
    assert (
        text[results[0].start : results[0].end]
        == "ou_cf31adb1a7b4b8635d13eea623deb99c"
    )
