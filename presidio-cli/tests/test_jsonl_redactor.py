import json
from pathlib import Path

import pytest

from presidio_cli.jsonl_redactor import run_pass2_redaction


def test_run_pass2_redaction_preserves_format_and_uses_presidio_plus(tmp_path: Path):
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    source = input_dir / "sample.jsonl"
    rows = [
        {
            "message": (
                "keep <SECRET_OPENAI_API_KEY_1> "
                'apiKey: "cr_5a119a1234567890abcdef1234567890" '
                "gitlab glpat-1234567890abcdef1234567890 "
                "lark ou_cf31adb1a7b4b8635d13eea623deb99c "
                "openrouter sk-or-v1-xxx"
            )
        },
        {
            "authorization": "Bearer ghp_123456789012345678901234567890123456",
            "cwd": "/Users/alice/project",
            "nested": {
                "note": (
                    "mongodb://alice:passw0rd@mongo.example.com/db "
                    "mint sk-mint-admin-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
                ),
            },
        },
    ]
    source.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )

    summary = run_pass2_redaction(input_dir, output_dir=tmp_path / "redacted-pass2")

    assert len(summary.files) == 1
    output_file = summary.output_dir / "sample.jsonl"
    redacted_rows = [json.loads(line) for line in output_file.read_text(encoding="utf-8").splitlines()]

    first = redacted_rows[0]["message"]
    assert "<SECRET_OPENAI_API_KEY_1>" in first
    assert "cr_5a119a1234567890abcdef1234567890" not in first
    assert "glpat-1234567890abcdef1234567890" not in first
    assert "ou_cf31adb1a7b4b8635d13eea623deb99c" not in first
    assert "<REDACTED_SECRET>" in first
    assert "<REDACTED_LARK_OPEN_ID>" in first
    assert "sk-or-v1-xxx" in first

    second = redacted_rows[1]
    assert second["authorization"] == "Bearer <REDACTED_SECRET>"
    assert second["cwd"] == "<REDACTED_ABSOLUTE_PATH>"
    assert (
        second["nested"]["note"]
        == (
            "mongodb://<REDACTED_USER>:<REDACTED_PASSWORD>@mongo.example.com/db "
            "mint <REDACTED_SECRET>"
        )
    )

    report = json.loads(summary.report_path.read_text(encoding="utf-8"))
    assert report["totals"]["files"] == 1
    assert report["totals"]["modified_lines"] == 2
    assert report["totals"]["rule_hits"]["lark_open_id"] == 1
    assert report["totals"]["rule_hits"]["token_gitlab"] == 1
    assert report["totals"]["rule_hits"]["token_mint"] == 1
    assert report["totals"]["rule_hits"]["auth_uri"] >= 1


def test_run_pass2_redaction_rejects_invalid_jsonl(tmp_path: Path):
    source = tmp_path / "broken.jsonl"
    source.write_text('{"ok": true}\nnot-json\n', encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid JSON on line 2"):
        run_pass2_redaction(source, output_dir=tmp_path / "out")


def test_run_pass2_redaction_preserves_harbor_shape(tmp_path: Path):
    source = tmp_path / "harbor.atif.jsonl"
    harbor_row = {
        "schema_version": "ATIF-v1.6",
        "session_id": "session-1",
        "agent": {
            "name": "codex",
            "extra": {
                "cwd": "/Users/alice/project",
            },
        },
        "steps": [
            {
                "step_id": 1,
                "source": "assistant",
                "message": "export OPENAI_API_KEY=sk-live-abcdefghijklmnopqrstuvwxyz",
                "tool_calls": [
                    {
                        "function_name": "exec_command",
                        "arguments": {
                            "cmd": "curl https://example.com && echo hf_abcdefghijklmnopqrstuvwxyz123456",
                        },
                    }
                ],
                "observation": {
                    "results": [
                        {
                            "content": "mongodb://alice:secretpass@mongo.example.com/db",
                        }
                    ]
                },
            }
        ],
    }
    source.write_text(json.dumps(harbor_row, ensure_ascii=False) + "\n", encoding="utf-8")

    summary = run_pass2_redaction(source, output_dir=tmp_path / "redacted-pass2")

    redacted = json.loads(
        (summary.output_dir / source.name).read_text(encoding="utf-8").strip()
    )

    assert redacted["schema_version"] == "ATIF-v1.6"
    assert redacted["session_id"] == "session-1"
    assert redacted["agent"]["name"] == "codex"
    assert redacted["agent"]["extra"]["cwd"] == "<REDACTED_ABSOLUTE_PATH>"
    assert len(redacted["steps"]) == 1
    assert redacted["steps"][0]["step_id"] == 1
    assert (
        redacted["steps"][0]["message"]
        == "export OPENAI_API_KEY=<REDACTED_SECRET>"
    )
    assert (
        redacted["steps"][0]["tool_calls"][0]["arguments"]["cmd"]
        == "curl https://example.com && echo <REDACTED_SECRET>"
    )
    assert (
        redacted["steps"][0]["observation"]["results"][0]["content"]
        == "mongodb://<REDACTED_USER>:<REDACTED_PASSWORD>@mongo.example.com/db"
    )


def test_run_pass2_redaction_catches_real_openrouter_and_mint_tokens(
    tmp_path: Path,
):
    source = tmp_path / "high-risk.jsonl"
    row = {
        "schema_version": "ATIF-v1.6",
        "steps": [
            {
                "message": (
                    "judge key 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 "
                    "placeholder sk-or-v1-xxx"
                ),
                "observation": {
                    "results": [
                        {
                            "content": (
                                "MINT_API_KEY=sk-mint-admin-"
                                "W0mjy0q5xdCl71MwDB99ZtqvDzjpTNBroFQrIAcW8Zo"
                            )
                        }
                    ]
                },
            }
        ],
    }
    source.write_text(json.dumps(row, ensure_ascii=False) + "\n", encoding="utf-8")

    summary = run_pass2_redaction(source, output_dir=tmp_path / "redacted-pass2")

    redacted = json.loads(
        (summary.output_dir / source.name).read_text(encoding="utf-8").strip()
    )
    step = redacted["steps"][0]

    assert "<REDACTED_SECRET>" in step["message"]
    assert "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" not in step["message"]
    assert "sk-or-v1-xxx" in step["message"]
    assert (
        step["observation"]["results"][0]["content"]
        == "MINT_API_KEY=<REDACTED_SECRET>"
    )

    report = json.loads(summary.report_path.read_text(encoding="utf-8"))
    assert report["totals"]["rule_hits"]["token_openrouter"] == 1
    assert report["totals"]["rule_hits"]["env_MINT_API_KEY"] == 1
