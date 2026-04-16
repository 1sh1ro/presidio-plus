import os
import pytest
from io import StringIO
from presidio_cli import cli


@pytest.fixture()
def problems(mocker):
    problem1 = mocker.Mock(
        line=1,
        column=7,
        score=1.0,
        type="PERSON",
        explanation=None,
        recognizer_result={},
    )
    problem2 = mocker.Mock(
        line=2,
        column=17,
        score=0.85,
        type="PERSON",
        explanation="some example",
        recognizer_result={},
    )
    return [problem1, problem2]


def test_find_files_recursively(temp_workspace, config):
    assert sorted(cli.find_files_recursively([temp_workspace], config)) == [
        os.path.join(temp_workspace, "dos.yml"),
        os.path.join(temp_workspace, "empty.txt"),
        os.path.join(temp_workspace, "errorfile"),
        os.path.join(temp_workspace, "non-ascii", "éçäγλνπ¥", "utf-8"),
        os.path.join(temp_workspace, *["s"] * 15, "file"),
        os.path.join(temp_workspace, "sub", "directory.txt", "empty.txt"),
    ]


@pytest.mark.parametrize(
    "arg_format",
    [
        "auto",
        "standard",
        "colored",
        "github",
        "parsable",
    ],
)
def test_show_problems(arg_format, problems):
    filepath = "./example.txt"

    rc = cli.show_problems(problems, filepath, arg_format, False)
    assert rc == 0


def test_show_problems_auto_gh(problems, monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_WORKFLOW", "true")

    filepath = "./example.txt"
    rc = cli.show_problems(problems, filepath, "auto", False)
    assert rc == 0


def test_show_problems_auto_color(problems, monkeypatch, mocker):
    monkeypatch.setenv("TERM", "xterm-256color")
    mocker.patch("sys.stdout")
    filepath = "./example.txt"
    rc = cli.show_problems(problems, filepath, "auto", False)
    assert rc == 0


def test_run_current_dir(temp_workspace, mocker):
    os.chdir(temp_workspace)
    mocker.patch("sys.argv", ["", "."])
    ec = mocker.patch("sys.exit")
    cli.run()
    ec.assert_called_once_with(0)


def test_run_with_config(temp_workspace, mocker):
    with open(os.path.join(temp_workspace, ".presidiocli"), "w") as f:
        f.write("extends: default\n")

    os.chdir(temp_workspace)
    mocker.patch("sys.argv", ["-c", ".presidiocli", "."])
    ec = mocker.patch("sys.exit")
    cli.run()
    ec.assert_called_once_with(0)


def test_run_with_stdin(mocker):
    mocked_args = mocker.Mock(stdin=True, config_data=None, config_file=None, files="")
    ec = mocker.patch("sys.exit")
    with mocker.patch("argparse.ArgumentParser.parse_args", return_value=mocked_args):
        with mocker.patch("sys.stdin", StringIO("Example input")):
            cli.run()
    ec.assert_called_once_with(0)


def test_run_pass2_jsonl_cli(temp_workspace, monkeypatch):
    from pathlib import Path

    from presidio_cli.jsonl_redactor import Pass2FileSummary, Pass2Summary
    from presidio_cli.jsonl_redactor_cli import run

    captured = {}

    def _run_pass2_redaction(**kwargs):
        captured.update(kwargs)
        output_dir = Path(kwargs["output_dir"]).resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = Path(kwargs["manifest_path"]).resolve()
        report_path = Path(kwargs["report_path"]).resolve()
        manifest_path.write_text("{}\n", encoding="utf-8")
        report_path.write_text("{}\n", encoding="utf-8")
        return Pass2Summary(
            input_path=Path(kwargs["input_path"]).resolve(),
            output_dir=output_dir,
            manifest_path=manifest_path,
            report_path=report_path,
            files=[
                Pass2FileSummary(
                    source_path=Path(temp_workspace) / "sample.jsonl",
                    output_path=output_dir / "sample.jsonl",
                    total_lines=1,
                    modified_lines=1,
                )
            ],
        )

    monkeypatch.setattr(
        "presidio_cli.jsonl_redactor_cli.run_pass2_redaction",
        _run_pass2_redaction,
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "presidio-pass2-jsonl",
            "--input",
            temp_workspace,
            "--output-dir",
            os.path.join(temp_workspace, "redacted-pass2"),
        ],
    )

    run()

    assert Path(captured["input_path"]).resolve() == Path(temp_workspace).resolve()
    assert Path(captured["manifest_path"]).name == "manifest.pass2.json"
    assert Path(captured["report_path"]).name == "secondary_redaction_report.json"
