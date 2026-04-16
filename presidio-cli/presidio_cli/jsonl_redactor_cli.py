from __future__ import annotations

import argparse
from pathlib import Path

from presidio_cli.jsonl_redactor import (
    _DEFAULT_MANIFEST_NAME,
    _DEFAULT_REPORT_NAME,
    run_pass2_redaction,
)


def run() -> None:
    parser = argparse.ArgumentParser(
        prog="presidio-pass2-jsonl",
        description="Second-pass JSONL redaction with Presidio Plus recognizers.",
    )
    parser.add_argument(
        "--input",
        "-i",
        required=True,
        help="JSONL file or directory containing JSONL files to redact.",
    )
    parser.add_argument(
        "--output-dir",
        "-o",
        default="redacted-pass2",
        help="Directory where redacted JSONL files should be written.",
    )
    parser.add_argument(
        "--manifest-name",
        default=_DEFAULT_MANIFEST_NAME,
        help="Manifest filename written inside the output directory.",
    )
    parser.add_argument(
        "--report-name",
        default=_DEFAULT_REPORT_NAME,
        help="Report filename written inside the output directory.",
    )
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    summary = run_pass2_redaction(
        input_path=Path(args.input),
        output_dir=output_dir,
        manifest_path=output_dir / args.manifest_name,
        report_path=output_dir / args.report_name,
    )

    print("Second-pass redaction finished.", flush=True)
    print(f"Processed {len(summary.files)} JSONL file(s).", flush=True)
    print(f"Wrote redacted files to: {summary.output_dir}", flush=True)
    print(f"Manifest: {summary.manifest_path}", flush=True)
    print(f"Report: {summary.report_path}", flush=True)
