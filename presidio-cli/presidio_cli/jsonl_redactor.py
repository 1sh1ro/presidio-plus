from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple

from presidio_analyzer.predefined_recognizers import (
    ApiKeyRecognizer,
    EmailRecognizer,
    InternalPathRecognizer,
    IpRecognizer,
    LarkOpenIdRecognizer,
)

_DEFAULT_MANIFEST_NAME = "manifest.pass2.json"
_DEFAULT_REPORT_NAME = "secondary_redaction_report.json"
_MASKED_PLACEHOLDER_PREFIX = "__PRESIDIO_PASS2_PLACEHOLDER_"
_REDACTED_SECRET = "<REDACTED_SECRET>"
_REDACTED_PRIVATE_KEY = "<REDACTED_PRIVATE_KEY>"
_REDACTED_USER = "<REDACTED_USER>"
_REDACTED_PASSWORD = "<REDACTED_PASSWORD>"
_REDACTED_ABSOLUTE_PATH = "<REDACTED_ABSOLUTE_PATH>"
_REDACTED_EMAIL = "<REDACTED_EMAIL>"
_REDACTED_IP = "<REDACTED_IP>"
_REDACTED_LARK_OPEN_ID = "<REDACTED_LARK_OPEN_ID>"

_EXISTING_PLACEHOLDER_RE = re.compile(
    r"<(?:"
    r"SECRET_[A-Z0-9_]+|"
    r"ABSOLUTE_PATH_[A-Z0-9_]+|"
    r"IP_ADDRESS_[A-Z0-9_]+|"
    r"URL_[A-Z0-9_]+|"
    r"EMAIL_ADDRESS_[A-Z0-9_]+|"
    r"ORGANIZATION_[A-Z0-9_]+|"
    r"SESSION_[A-Z0-9_]+|"
    r"REDACTED_[A-Z0-9_]+"
    r")>"
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_AUTH_URI_RE = re.compile(
    r"(?P<scheme>\b[a-z][a-z0-9+.-]*://)"
    r"(?P<user>[^:@/\s]+):(?P<password>[^@/\s]+)@",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(
    r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_UNIX_PATH_RE = re.compile(
    r"(?P<prefix>^|[\s\"'`=:(\[{<])(?P<value>/(?:[^/\s]+/)*[^/\s]+)",
    re.MULTILINE,
)
_HOME_PATH_RE = re.compile(
    r"(?P<prefix>^|[\s\"'`=:(\[{<])(?P<value>~/(?:[^/\s]+/)*[^/\s]+)",
    re.MULTILINE,
)
_WINDOWS_PATH_RE = re.compile(
    r"(?P<prefix>^|[\s\"'`=:(\[{<])"
    r"(?P<value>[A-Za-z]:(?:\\+|/)(?:[^\\/\s]+(?:(?:\\+|/)+[^\\/\s]+)*))",
    re.MULTILINE,
)
_WINDOWS_UNC_PATH_RE = re.compile(
    r"(?P<prefix>^|[\s\"'`=:(\[{<])(?P<value>\\\\[^\\/\s]+(?:\\+[^\\/\s]+)+)",
    re.MULTILINE,
)
_ENV_ASSIGN_RE = re.compile(
    r"(?P<prefix>(?:^|[\s;,{[])(?:export\s+)?)"
    r"(?P<key>[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*)"
    r"(?P<sep>\s*=\s*)"
    r"(?P<value>"
    r'\\"(?:[^"\\]|\\.)*\\"|'
    r'"(?:[^"\\]|\\.)*"|'
    r"'(?:[^'\\]|\\.)*'|"
    r"[^\s,;]+"
    r")",
    re.MULTILINE,
)
_JSON_ASSIGN_RE = re.compile(
    r"(?P<prefix>(?:^|[{,]\s*))"
    r"(?P<quote>\\?\"|')"
    r"(?P<key>[A-Za-z][A-Za-z0-9_]*(?:_[A-Za-z0-9]+)*)"
    r"(?P=quote)"
    r"(?P<sep>\s*:\s*)"
    r"(?P<value>"
    r'\\"(?:[^"\\]|\\.)*\\"|'
    r'"(?:[^"\\]|\\.)*"|'
    r"'(?:[^'\\]|\\.)*'|"
    r"[^\s,}]+"
    r")",
    re.MULTILINE,
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+(?P<token>[A-Za-z0-9._=-]{10,})")
_SHORT_MASKED_VALUE_RE = re.compile(r"^[*xX#-]{3,}$")

_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("token_mint", re.compile(r"\bsk-mint-admin-[A-Za-z0-9_-]{10,}\b")),
    ("token_anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{10,}\b")),
    ("token_openrouter", re.compile(r"\bsk-or-v1-[A-Za-z0-9_-]{10,}\b")),
    ("token_openai", re.compile(r"\bsk-(?!ant-|or-v1-|mint-admin-)[A-Za-z0-9_-]{10,}\b")),
    ("token_github", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("token_github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("token_gitlab", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("token_huggingface", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("token_slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("token_aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("token_aliyun_access_key", re.compile(r"\bLTAI[A-Za-z0-9]{12,}\b")),
)

_KNOWN_TOKEN_PREFIXES = (
    "sk-mint-admin-",
    "sk-mint-",
    "sk-or-v1-",
    "sk-ant-",
    "sk-",
    "ghp_",
    "github_pat_",
    "glpat-",
    "hf_",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
    "AKIA",
    "ASIA",
    "LTAI",
)

_PATH_FIELD_NAMES = {
    "cwd",
    "path",
    "source_path",
    "session_file",
    "workdir",
    "directory",
}
_GENERIC_SECRET_FIELD_NAMES = {
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "private_key",
    "connection_string",
    "authorization",
    "cookie",
    "access_token",
    "access_key",
    "client_secret",
    "refresh_token",
}
_EMPTY_LIKE_VALUES = {"", "none", "null", "nil", "n/a", "na", "unset", "unknown"}
_TEMPLATE_VALUE_RE = re.compile(
    r"(?i)^(?:"
    r"your[_ -]?(?:api[_ -]?key|token|secret|password|private[_ -]?key)|"
    r"your-key-here|"
    r"dummy(?:[_ -]?(?:token|key|secret|password|private[_ -]?key))?|"
    r"example(?:[_ -]?(?:token|key|secret|password|private[_ -]?key))?|"
    r"placeholder(?:[_ -]?(?:token|key|secret|password|private[_ -]?key))?|"
    r"sample(?:[_ -]?(?:token|key|secret|password|private[_ -]?key))?|"
    r"changeme|"
    r"replace[_ -]?me"
    r")$"
)
_REFERENCE_VALUE_RE = re.compile(
    r"^\s*(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$\([^)]*\)|\{\{[^}]+\}\})\s*$"
)
_MASKED_VALUE_RE = re.compile(r"^[*xX#-]{4,}$")


class PresidioFinding(NamedTuple):
    start: int
    end: int
    entity_type: str
    text: str


@dataclass(slots=True)
class Pass2FileSummary:
    source_path: Path
    output_path: Path
    total_lines: int = 0
    modified_lines: int = 0
    rule_hits: Counter[str] = field(default_factory=Counter)

    def to_manifest_dict(self) -> dict[str, Any]:
        return {
            "source": str(self.source_path),
            "output": str(self.output_path),
            "total_lines": self.total_lines,
            "modified_lines": self.modified_lines,
        }

    def to_report_dict(self) -> dict[str, Any]:
        return {
            "source": str(self.source_path),
            "output": str(self.output_path),
            "total_lines": self.total_lines,
            "modified_lines": self.modified_lines,
            "rule_hits": dict(sorted(self.rule_hits.items())),
        }


@dataclass(slots=True)
class Pass2Summary:
    input_path: Path
    output_dir: Path
    manifest_path: Path
    report_path: Path
    files: list[Pass2FileSummary]


class PresidioPlusSecondPassRedactor:
    def __init__(self) -> None:
        self._recognizers = [
            ApiKeyRecognizer(),
            InternalPathRecognizer(),
            LarkOpenIdRecognizer(),
            EmailRecognizer(),
            IpRecognizer(),
        ]

    def redact_value(
        self,
        value: Any,
        *,
        field_name: str | None = None,
    ) -> tuple[Any, Counter[str]]:
        if isinstance(value, dict):
            return self.redact_mapping(value)
        if isinstance(value, list):
            return self.redact_list(value, field_name=field_name)
        if isinstance(value, str):
            return self.redact_string(value, field_name=field_name)
        return value, Counter()

    def redact_mapping(self, value: dict[str, Any]) -> tuple[dict[str, Any], Counter[str]]:
        redacted: dict[str, Any] = {}
        hits: Counter[str] = Counter()
        for key, item in value.items():
            next_value, next_hits = self.redact_value(item, field_name=key)
            redacted[key] = next_value
            hits.update(next_hits)
        return redacted, hits

    def redact_list(
        self,
        value: list[Any],
        *,
        field_name: str | None = None,
    ) -> tuple[list[Any], Counter[str]]:
        redacted: list[Any] = []
        hits: Counter[str] = Counter()
        for item in value:
            next_value, next_hits = self.redact_value(item, field_name=field_name)
            redacted.append(next_value)
            hits.update(next_hits)
        return redacted, hits

    def redact_string(
        self,
        value: str,
        *,
        field_name: str | None = None,
    ) -> tuple[str, Counter[str]]:
        normalized_field = _normalize_key(field_name)
        if normalized_field in _PATH_FIELD_NAMES and _is_absolute_path_like(value):
            return _REDACTED_ABSOLUTE_PATH, Counter({"field_absolute_path": 1})

        if normalized_field in _GENERIC_SECRET_FIELD_NAMES:
            if _should_preserve_secret_like_value(value):
                return value, Counter()

            redacted_value, hits = self.redact_text(value)
            if redacted_value != value:
                return redacted_value, hits

            if normalized_field == "private_key":
                return _REDACTED_PRIVATE_KEY, Counter({"field_private_key": 1})
            category = f"field_{normalized_field}" if normalized_field else "field_secret"
            return _REDACTED_SECRET, Counter({category: 1})

        return self.redact_text(value)

    def redact_text(self, text: str) -> tuple[str, Counter[str]]:
        masked_text, placeholders = _mask_existing_placeholders(text)
        current = masked_text
        hits: Counter[str] = Counter()

        current, next_hits = _replace_private_key_blocks(current)
        hits.update(next_hits)
        current, next_hits = _replace_authenticated_uris(current)
        hits.update(next_hits)
        current, next_hits = _replace_assignments(current, _ENV_ASSIGN_RE, json_style=False)
        hits.update(next_hits)
        current, next_hits = _replace_assignments(current, _JSON_ASSIGN_RE, json_style=True)
        hits.update(next_hits)
        current, next_hits = _replace_bearer_tokens(current)
        hits.update(next_hits)
        current, next_hits = _replace_known_tokens(current)
        hits.update(next_hits)
        current, next_hits = _replace_emails(current)
        hits.update(next_hits)
        current, next_hits = _replace_ipv4(current)
        hits.update(next_hits)
        current, next_hits = _replace_absolute_paths(current)
        hits.update(next_hits)
        current, next_hits = _replace_presidio_findings(current, self._recognizers)
        hits.update(next_hits)

        return _restore_masked_placeholders(current, placeholders), hits


def run_pass2_redaction(
    input_path: Path,
    *,
    output_dir: Path | None = None,
    manifest_path: Path | None = None,
    report_path: Path | None = None,
) -> Pass2Summary:
    """
    Redact a Harbor-style JSONL export without changing its schema.

    The function reads each JSONL row as a JSON object, recursively walks
    nested dict/list/string values, and only rewrites sensitive string
    content. Row count, field layout, object nesting, and list structure stay
    compatible with the input Harbor export so downstream analysis scripts can
    keep consuming the result as the same data format.
    """
    source_root = input_path.expanduser().resolve()
    output_root = (output_dir or Path("redacted-pass2")).expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)

    manifest_target = (
        manifest_path.expanduser().resolve()
        if manifest_path is not None
        else output_root / _DEFAULT_MANIFEST_NAME
    )
    report_target = (
        report_path.expanduser().resolve()
        if report_path is not None
        else output_root / _DEFAULT_REPORT_NAME
    )
    manifest_target.parent.mkdir(parents=True, exist_ok=True)
    report_target.parent.mkdir(parents=True, exist_ok=True)

    files = _discover_jsonl_files(source_root)
    summaries: list[Pass2FileSummary] = []
    aggregate_hits: Counter[str] = Counter()
    total_lines = 0
    total_modified_lines = 0

    for source in files:
        relative = source.name if source_root.is_file() else str(source.relative_to(source_root))
        destination = output_root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        summary = _process_jsonl_file(source, destination)
        summaries.append(summary)
        aggregate_hits.update(summary.rule_hits)
        total_lines += summary.total_lines
        total_modified_lines += summary.modified_lines

    manifest_payload = {
        "generated_at": _utc_now_isoformat(),
        "input_path": str(source_root),
        "output_dir": str(output_root),
        "files": [summary.to_manifest_dict() for summary in summaries],
    }
    manifest_target.write_text(
        json.dumps(manifest_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    report_payload = {
        "generated_at": _utc_now_isoformat(),
        "input_path": str(source_root),
        "output_dir": str(output_root),
        "totals": {
            "files": len(summaries),
            "lines": total_lines,
            "modified_lines": total_modified_lines,
            "rule_hits": dict(sorted(aggregate_hits.items())),
        },
        "top_categories": [
            {"category": category, "count": count}
            for category, count in sorted(
                aggregate_hits.items(),
                key=lambda item: (-item[1], item[0]),
            )
        ],
        "files": [summary.to_report_dict() for summary in summaries],
    }
    report_target.write_text(
        json.dumps(report_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    return Pass2Summary(
        input_path=source_root,
        output_dir=output_root,
        manifest_path=manifest_target,
        report_path=report_target,
        files=summaries,
    )


def run_harbor_pass2_redaction(
    input_path: Path,
    *,
    output_dir: Path | None = None,
    manifest_path: Path | None = None,
    report_path: Path | None = None,
) -> Pass2Summary:
    """Compatibility alias for Harbor second-pass redaction workflows."""
    return run_pass2_redaction(
        input_path=input_path,
        output_dir=output_dir,
        manifest_path=manifest_path,
        report_path=report_path,
    )


def _discover_jsonl_files(path: Path) -> list[Path]:
    if not path.exists():
        raise FileNotFoundError(f"{path} does not exist.")
    if path.is_file():
        if path.suffix.lower() != ".jsonl":
            raise ValueError(f"{path} is not a .jsonl file.")
        return [path]
    return sorted(candidate for candidate in path.rglob("*.jsonl") if candidate.is_file())


def _process_jsonl_file(source: Path, destination: Path) -> Pass2FileSummary:
    redactor = PresidioPlusSecondPassRedactor()
    summary = Pass2FileSummary(source_path=source, output_path=destination)
    output_lines: list[str] = []

    with source.open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            summary.total_lines += 1
            stripped = raw_line.rstrip("\n")
            if not stripped.strip():
                output_lines.append(stripped)
                continue

            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSON on line {line_number} of {source}."
                ) from exc

            redacted_payload, hits = redactor.redact_value(payload)
            summary.rule_hits.update(hits)
            if redacted_payload != payload:
                summary.modified_lines += 1
            output_lines.append(
                json.dumps(redacted_payload, ensure_ascii=False, separators=(",", ":"))
            )

    destination.write_text(
        "\n".join(output_lines) + ("\n" if output_lines else ""),
        encoding="utf-8",
    )
    return summary


def _replace_private_key_blocks(text: str) -> tuple[str, Counter[str]]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return _REDACTED_PRIVATE_KEY

    redacted = _PRIVATE_KEY_BLOCK_RE.sub(repl, text)
    if count == 0:
        return redacted, Counter()
    return redacted, Counter({"private_key_block": count})


def _replace_authenticated_uris(text: str) -> tuple[str, Counter[str]]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        user = match.group("user")
        password = match.group("password")
        if _is_masked_placeholder_token(user) and _is_masked_placeholder_token(password):
            return match.group(0)
        if _is_masked_placeholder_token(user):
            count += 1
            return f"{match.group('scheme')}{user}:{_REDACTED_PASSWORD}@"
        if _is_masked_placeholder_token(password):
            count += 1
            return f"{match.group('scheme')}{_REDACTED_USER}:{password}@"
        if _should_preserve_secret_like_value(user) or _should_preserve_secret_like_value(password):
            return match.group(0)
        count += 1
        return f"{match.group('scheme')}{_REDACTED_USER}:{_REDACTED_PASSWORD}@"

    redacted = _AUTH_URI_RE.sub(repl, text)
    if count == 0:
        return redacted, Counter()
    return redacted, Counter({"auth_uri": count})


def _replace_assignments(
    text: str,
    pattern: re.Pattern[str],
    *,
    json_style: bool,
) -> tuple[str, Counter[str]]:
    hits: Counter[str] = Counter()

    def repl(match: re.Match[str]) -> str:
        key = match.group("key")
        if not _is_secret_env_key(key):
            return match.group(0)

        raw_value = match.group("value")
        normalized_value = _unwrap_assignment_value(raw_value)
        if _should_preserve_secret_like_value(normalized_value):
            return match.group(0)

        hits[f"env_{key.upper()}"] += 1
        if json_style:
            return (
                f"{match.group('prefix')}{match.group('quote')}{key}{match.group('quote')}"
                f"{match.group('sep')}{_rebuild_assignment_value(raw_value)}"
            )
        return (
            f"{match.group('prefix')}{key}{match.group('sep')}"
            f"{_rebuild_assignment_value(raw_value)}"
        )

    return pattern.sub(repl, text), hits


def _replace_bearer_tokens(text: str) -> tuple[str, Counter[str]]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        token = match.group("token")
        if _should_preserve_secret_like_value(token):
            return match.group(0)
        count += 1
        return f"Bearer {_REDACTED_SECRET}"

    redacted = _BEARER_RE.sub(repl, text)
    if count == 0:
        return redacted, Counter()
    return redacted, Counter({"bearer_token": count})


def _replace_known_tokens(text: str) -> tuple[str, Counter[str]]:
    current = text
    hits: Counter[str] = Counter()
    for category, pattern in _TOKEN_PATTERNS:
        count = 0

        def repl(match: re.Match[str]) -> str:
            nonlocal count
            token = match.group(0)
            if _should_preserve_secret_like_value(token):
                return token
            count += 1
            return _REDACTED_SECRET

        current = pattern.sub(repl, current)
        if count:
            hits[category] += count
    return current, hits


def _replace_emails(text: str) -> tuple[str, Counter[str]]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        candidate = match.group(0)
        if candidate.lower().startswith("git@") and match.end() < len(text) and text[
            match.end()
        ] in ":/":
            return candidate
        count += 1
        return _REDACTED_EMAIL

    redacted = _EMAIL_RE.sub(repl, text)
    if count == 0:
        return redacted, Counter()
    return redacted, Counter({"email": count})


def _replace_ipv4(text: str) -> tuple[str, Counter[str]]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        candidate = match.group(0)
        if not _is_valid_ipv4(candidate):
            return candidate
        count += 1
        return _REDACTED_IP

    redacted = _IPV4_RE.sub(repl, text)
    if count == 0:
        return redacted, Counter()
    return redacted, Counter({"ipv4": count})


def _replace_absolute_paths(text: str) -> tuple[str, Counter[str]]:
    current = text
    hits: Counter[str] = Counter()
    replacements = (
        ("unix_path", _UNIX_PATH_RE),
        ("unix_path", _HOME_PATH_RE),
        ("windows_path", _WINDOWS_PATH_RE),
        ("windows_path", _WINDOWS_UNC_PATH_RE),
    )

    for category, pattern in replacements:
        count = 0

        def repl(match: re.Match[str]) -> str:
            nonlocal count
            candidate = _trim_path_value(match.group("value"))
            if not candidate or not _is_absolute_path_like(candidate):
                return match.group(0)
            count += 1
            prefix = match.group("prefix")
            suffix = match.group("value")[len(candidate) :]
            return f"{prefix}{_REDACTED_ABSOLUTE_PATH}{suffix}"

        current = pattern.sub(repl, current)
        if count:
            hits[category] += count

    return current, hits


def _replace_presidio_findings(
    text: str,
    recognizers: list[Any],
) -> tuple[str, Counter[str]]:
    findings = _collect_presidio_findings(text, recognizers)
    if not findings:
        return text, Counter()

    hits: Counter[str] = Counter()
    pieces: list[str] = []
    cursor = 0

    for finding in findings:
        replacement, category = _render_presidio_finding(text, finding)
        if replacement is None or category is None:
            continue
        pieces.append(text[cursor : finding.start])
        pieces.append(replacement)
        cursor = finding.end
        hits[category] += 1

    pieces.append(text[cursor:])
    return "".join(pieces), hits


def _collect_presidio_findings(
    text: str,
    recognizers: list[Any],
) -> list[PresidioFinding]:
    findings: list[PresidioFinding] = []
    for recognizer in recognizers:
        if not getattr(recognizer, "is_loaded", False):
            recognizer.load()
            recognizer.is_loaded = True
        for result in recognizer.analyze(
            text=text,
            entities=recognizer.get_supported_entities(),
            nlp_artifacts=None,
        ):
            if result.start >= result.end:
                continue
            value = text[result.start : result.end]
            if not value or _should_preserve_secret_like_value(value):
                continue
            findings.append(
                PresidioFinding(
                    start=result.start,
                    end=result.end,
                    entity_type=result.entity_type,
                    text=value,
                )
            )

    return _dedupe_findings(findings)


def _dedupe_findings(findings: list[PresidioFinding]) -> list[PresidioFinding]:
    selected: list[PresidioFinding] = []
    occupied: list[tuple[int, int]] = []
    priority = {
        "PRIVATE_KEY": 100,
        "CONNECTION_STRING": 95,
        "API_KEY": 90,
        "ACCESS_TOKEN": 90,
        "JWT_TOKEN": 90,
        "LARK_OPEN_ID": 85,
        "INTERNAL_PATH": 80,
        "EMAIL_ADDRESS": 70,
        "IP_ADDRESS": 70,
    }
    for finding in sorted(
        findings,
        key=lambda item: (priority.get(item.entity_type, 0), item.end - item.start),
        reverse=True,
    ):
        overlaps = False
        for start, end in occupied:
            if not (finding.end <= start or finding.start >= end):
                overlaps = True
                break
        if overlaps:
            continue
        selected.append(finding)
        occupied.append((finding.start, finding.end))
    return sorted(selected, key=lambda item: item.start)


def _render_presidio_finding(
    text: str,
    finding: PresidioFinding,
) -> tuple[str | None, str | None]:
    assignment_key = _find_assignment_key(text, finding.start, finding.end)
    value = finding.text

    if finding.entity_type == "PRIVATE_KEY":
        return _REDACTED_PRIVATE_KEY, "private_key_block"
    if finding.entity_type == "CONNECTION_STRING":
        rendered = _redact_connection_string_value(value)
        category = "auth_uri" if rendered != _REDACTED_SECRET else "connection_string"
        return rendered, category
    if finding.entity_type in {"API_KEY", "ACCESS_TOKEN", "JWT_TOKEN"}:
        if assignment_key:
            return _REDACTED_SECRET, f"env_{assignment_key}"
        if finding.entity_type == "JWT_TOKEN":
            return _REDACTED_SECRET, "jwt_token"
        token_category = _categorize_token(value)
        if value.startswith("Bearer "):
            return f"Bearer {_REDACTED_SECRET}", "bearer_token"
        return _REDACTED_SECRET, token_category
    if finding.entity_type == "LARK_OPEN_ID":
        return _REDACTED_LARK_OPEN_ID, "lark_open_id"
    if finding.entity_type == "INTERNAL_PATH":
        category = "windows_path" if _looks_like_windows_path(value) else "unix_path"
        return _REDACTED_ABSOLUTE_PATH, category
    if finding.entity_type == "EMAIL_ADDRESS":
        return _REDACTED_EMAIL, "email"
    if finding.entity_type == "IP_ADDRESS":
        return _REDACTED_IP, "ipv4"
    return None, None


def _find_assignment_key(text: str, start: int, end: int) -> str | None:
    window_start = max(0, start - 120)
    window_end = min(len(text), end + 8)
    snippet = text[window_start:window_end]
    relative_start = start - window_start
    relative_end = end - window_start
    patterns = (
        re.compile(
            r"(?P<key>[A-Za-z][A-Za-z0-9_]*(?:_[A-Za-z0-9]+)*)\s*(?:[:=]|=>)\s*"
            r"(?:\\?['\"])?(?P<value>[^\s,;}{\]]+)"
        ),
        re.compile(
            r"(?P<key>[A-Za-z][A-Za-z0-9_]*)\s*(?:[:=]|=>)\s*"
            r"(?:\\?['\"])?(?P<value>[^\s,;}{\]]+)"
        ),
    )
    for pattern in patterns:
        for match in pattern.finditer(snippet):
            if match.start("value") <= relative_start and match.end("value") >= relative_end:
                key = match.group("key").upper()
                if _is_secret_env_key(key) or _normalize_key(key) in _GENERIC_SECRET_FIELD_NAMES:
                    return key
    return None


def _redact_connection_string_value(value: str) -> str:
    if _AUTH_URI_RE.search(value):
        return _AUTH_URI_RE.sub(
            lambda match: (
                f"{match.group('scheme')}{_REDACTED_USER}:{_REDACTED_PASSWORD}@"
            ),
            value,
        )
    if ";" in value:
        redacted = re.sub(
            r"(?i)(password|pwd|accountkey|sharedaccesskey|sharedaccesssignature)="
            r"([^;]+)",
            lambda match: f"{match.group(1)}={_REDACTED_SECRET}",
            value,
        )
        return redacted if redacted != value else _REDACTED_SECRET
    return _REDACTED_SECRET


def _categorize_token(value: str) -> str:
    if value.startswith("sk-mint-admin-"):
        return "token_mint"
    if value.startswith("sk-ant-"):
        return "token_anthropic"
    if value.startswith("sk-or-v1-"):
        return "token_openrouter"
    if value.startswith("sk-"):
        return "token_openai"
    if value.startswith("ghp_"):
        return "token_github"
    if value.startswith("github_pat_"):
        return "token_github_pat"
    if value.startswith("glpat-"):
        return "token_gitlab"
    if value.startswith("hf_"):
        return "token_huggingface"
    if value.startswith("xox"):
        return "token_slack"
    if value.startswith(("AKIA", "ASIA")):
        return "token_aws_access_key"
    if value.startswith("LTAI"):
        return "token_aliyun_access_key"
    if value.startswith("glpat-"):
        return "token_gitlab"
    if value.startswith("eyJ") and value.count(".") == 2:
        return "jwt_token"
    return "presidio_secret"


def _unwrap_assignment_value(value: str) -> str:
    stripped = value.strip()
    wrappers = ('\\"', '"', "'")
    for wrapper in wrappers:
        if stripped.startswith(wrapper) and stripped.endswith(wrapper):
            return stripped[len(wrapper) : -len(wrapper)]
    return stripped


def _rebuild_assignment_value(template_value: str) -> str:
    stripped = template_value.strip()
    if stripped.startswith('\\"') and stripped.endswith('\\"'):
        return '\\"<REDACTED_SECRET>\\"'
    if stripped.startswith('"') and stripped.endswith('"'):
        return '"<REDACTED_SECRET>"'
    if stripped.startswith("'") and stripped.endswith("'"):
        return "'<REDACTED_SECRET>'"
    return _REDACTED_SECRET


def _should_preserve_secret_like_value(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if _looks_like_token_placeholder(stripped):
        return True
    if _is_masked_placeholder_token(stripped):
        return True
    if _EXISTING_PLACEHOLDER_RE.fullmatch(stripped):
        return True
    if stripped.lower() in _EMPTY_LIKE_VALUES:
        return True
    if "${" in stripped or "$(" in stripped or "{{" in stripped:
        return True
    if _REFERENCE_VALUE_RE.fullmatch(stripped):
        return True
    if _MASKED_VALUE_RE.fullmatch(stripped):
        return True
    return _TEMPLATE_VALUE_RE.search(stripped) is not None


def _looks_like_token_placeholder(value: str) -> bool:
    suffix = _strip_known_token_prefix(value)
    if suffix is None:
        return False

    normalized = suffix.strip()
    if not normalized:
        return True

    if _SHORT_MASKED_VALUE_RE.fullmatch(normalized):
        return True

    lowered = normalized.lower()
    if lowered in {
        "xxx",
        "xxxx",
        "xxxxx",
        "your-key-here",
        "your-api-key-here",
        "your-token-here",
    }:
        return True

    return _TEMPLATE_VALUE_RE.search(normalized) is not None


def _strip_known_token_prefix(value: str) -> str | None:
    lowered = value.lower()
    for prefix in _KNOWN_TOKEN_PREFIXES:
        if lowered.startswith(prefix.lower()):
            return value[len(prefix) :]
    return None


def _mask_existing_placeholders(text: str) -> tuple[str, dict[str, str]]:
    placeholders: dict[str, str] = {}

    def repl(match: re.Match[str]) -> str:
        token = f"{_MASKED_PLACEHOLDER_PREFIX}{len(placeholders) + 1:04d}__"
        placeholders[token] = match.group(0)
        return token

    return _EXISTING_PLACEHOLDER_RE.sub(repl, text), placeholders


def _restore_masked_placeholders(text: str, placeholders: dict[str, str]) -> str:
    restored = text
    for token, value in placeholders.items():
        restored = restored.replace(token, value)
    return restored


def _is_masked_placeholder_token(value: str) -> bool:
    return value.startswith(_MASKED_PLACEHOLDER_PREFIX) and value.endswith("__")


def _normalize_key(value: str | None) -> str:
    if not value:
        return ""
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    snake = re.sub(r"[^A-Za-z0-9]+", "_", snake)
    return snake.lower().strip("_")


def _is_secret_env_key(key: str) -> bool:
    parts = [part for part in key.upper().split("_") if part]
    if not parts:
        return False
    joined = "_".join(parts)
    if joined in {
        "API_KEY",
        "ACCESS_KEY",
        "ACCESS_TOKEN",
        "AUTHORIZATION",
        "CLIENT_SECRET",
        "CONNECTION_STRING",
        "COOKIE",
        "PASSWORD",
        "PRIVATE_KEY",
        "REFRESH_TOKEN",
        "SECRET",
        "TOKEN",
    }:
        return True
    if len(parts) >= 2 and parts[-2:] in (
        ["API", "KEY"],
        ["ACCESS", "KEY"],
        ["ACCESS", "TOKEN"],
        ["CLIENT", "SECRET"],
        ["CONNECTION", "STRING"],
        ["PRIVATE", "KEY"],
        ["REFRESH", "TOKEN"],
    ):
        return True
    return parts[-1] in {"TOKEN", "SECRET", "PASSWORD", "COOKIE", "AUTHORIZATION"}


def _is_absolute_path_like(value: str) -> bool:
    return (
        value.startswith("/")
        or value.startswith("~/")
        or bool(re.match(r"^[A-Za-z]:[\\/]", value))
        or bool(re.match(r"^\\\\[^\\]+\\[^\\]+", value))
    )


def _looks_like_windows_path(value: str) -> bool:
    return bool(re.match(r"^(?:[A-Za-z]:[\\/]|\\\\)", value))


def _trim_path_value(value: str) -> str:
    trimmed = value
    while trimmed and trimmed[-1] in "`\"'),.;:!?]}>":
        trimmed = trimmed[:-1]
    return trimmed


def _is_valid_ipv4(value: str) -> bool:
    try:
        return all(0 <= int(part) <= 255 for part in value.split("."))
    except ValueError:
        return False


def _utc_now_isoformat() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
