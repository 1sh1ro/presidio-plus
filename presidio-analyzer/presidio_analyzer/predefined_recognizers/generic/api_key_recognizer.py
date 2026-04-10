import logging
import os
from dataclasses import dataclass
from typing import Callable, List, Optional

import regex as re

from presidio_analyzer import (
    AnalysisExplanation,
    EntityRecognizer,
    LocalRecognizer,
    PatternRecognizer,
    RecognizerResult,
)

logger = logging.getLogger("presidio-analyzer")

REGEX_TIMEOUT_SECONDS = int(os.environ.get("REGEX_TIMEOUT_SECONDS", 60))


@dataclass
class SecretPattern:
    name: str
    entity_type: str
    regex: str
    score: float
    flags: int = re.IGNORECASE | re.MULTILINE
    group_name: Optional[str] = None
    validator: Optional[Callable[[str], bool]] = None
    compiled_regex: Optional[re.Pattern] = None


class ApiKeyRecognizer(LocalRecognizer):
    """
    Recognize API keys, access tokens, JWTs, private keys and DSNs.

    The recognizer focuses on strong shapes and high-confidence label/value
    assignments to reduce false positives for common config text.
    """

    CONTEXT = [
        "api",
        "key",
        "token",
        "secret",
        "bearer",
        "authorization",
        "credential",
        "credentials",
        "client_secret",
        "connection string",
        "dsn",
    ]

    SUPPORTED_ENTITIES = [
        "API_KEY",
        "ACCESS_TOKEN",
        "JWT_TOKEN",
        "PRIVATE_KEY",
        "CONNECTION_STRING",
    ]
    UUID_SHAPED_SECRET = re.compile(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        flags=re.IGNORECASE,
    )
    CR_TOKEN = re.compile(
        r"cr_[A-Za-z0-9]{20,255}$",
        flags=re.IGNORECASE,
    )
    OPTIONAL_ESCAPED_QUOTE = r'(?:\\?["\'])?'

    def __init__(
        self,
        patterns: Optional[List[SecretPattern]] = None,
        context: Optional[List[str]] = None,
        supported_language: str = "en",
        supported_entities: Optional[List[str]] = None,
        name: Optional[str] = None,
    ):
        self.patterns = patterns if patterns else self._create_default_patterns()
        context = context if context else self.CONTEXT
        supported_entities = supported_entities if supported_entities else self.SUPPORTED_ENTITIES
        super().__init__(
            supported_entities=supported_entities,
            supported_language=supported_language,
            name=name,
            context=context,
        )

    def load(self) -> None:
        """No-op; regexes are compiled lazily."""

    def analyze(
        self,
        text: str,
        entities: List[str],
        nlp_artifacts=None,
    ) -> List[RecognizerResult]:
        results = []
        requested_entities = set(entities or self.supported_entities)

        for pattern in self.patterns:
            if pattern.entity_type not in requested_entities:
                continue

            if not pattern.compiled_regex:
                pattern.compiled_regex = re.compile(pattern.regex, flags=pattern.flags)

            try:
                matches = pattern.compiled_regex.finditer(
                    text, timeout=REGEX_TIMEOUT_SECONDS
                )
            except TimeoutError:
                logger.warning(
                    "Regex pattern '%s' timed out after %s seconds, skipping.",
                    pattern.name,
                    REGEX_TIMEOUT_SECONDS,
                    exc_info=True,
                )
                continue

            for match in matches:
                start, end = self._get_match_span(match, pattern.group_name)
                current_match = text[start:end]
                if not current_match:
                    continue

                if pattern.validator and not pattern.validator(current_match):
                    continue

                explanation = PatternRecognizer.build_regex_explanation(
                    self.name,
                    pattern.name,
                    pattern.regex,
                    pattern.score,
                    True,
                    pattern.flags,
                )
                results.append(
                    RecognizerResult(
                        entity_type=pattern.entity_type,
                        start=start,
                        end=end,
                        score=pattern.score,
                        analysis_explanation=explanation,
                        recognition_metadata={
                            RecognizerResult.RECOGNIZER_NAME_KEY: self.name,
                            RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id,
                        },
                    )
                )

        return EntityRecognizer.remove_duplicates(results)

    @staticmethod
    def _get_match_span(match, group_name: Optional[str]) -> tuple[int, int]:
        if group_name:
            return match.span(group_name)
        return match.span()

    @classmethod
    def _create_default_patterns(cls) -> List[SecretPattern]:
        return [
            SecretPattern(
                name="Private key block",
                entity_type="PRIVATE_KEY",
                regex=(
                    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
                    r"[\s\S]+?"
                    r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
                ),
                score=1.0,
                flags=re.MULTILINE,
            ),
            SecretPattern(
                name="OpenAI API key",
                entity_type="API_KEY",
                regex=r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b",
                score=0.95,
                validator=cls._is_probable_secret,
            ),
            SecretPattern(
                name="GitHub token",
                entity_type="ACCESS_TOKEN",
                regex=r"\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b",
                score=0.95,
            ),
            SecretPattern(
                name="Slack token",
                entity_type="ACCESS_TOKEN",
                regex=r"\bxox[baprs]-[A-Za-z0-9-]{10,48}\b",
                score=0.9,
            ),
            SecretPattern(
                name="GitLab personal access token",
                entity_type="ACCESS_TOKEN",
                regex=r"\bglpat-[A-Za-z0-9_-]{20,255}\b",
                score=0.95,
            ),
            SecretPattern(
                name="Hugging Face token",
                entity_type="ACCESS_TOKEN",
                regex=r"\bhf_[A-Za-z0-9]{20,255}\b",
                score=0.9,
            ),
            SecretPattern(
                name="AWS access key id",
                entity_type="API_KEY",
                regex=r"\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA|AGPA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b",
                score=0.9,
            ),
            SecretPattern(
                name="JWT token",
                entity_type="JWT_TOKEN",
                regex=r"(?P<secret>eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9._-]{10,})",
                score=0.95,
                group_name="secret",
                validator=cls._is_jwt,
            ),
            SecretPattern(
                name="Bearer token",
                entity_type="ACCESS_TOKEN",
                regex=r"\bBearer\s+(?P<secret>[A-Za-z0-9._~+/\-=]+)",
                score=0.85,
                group_name="secret",
                validator=cls._is_bearer_token,
            ),
            SecretPattern(
                name="Labeled API key assignment",
                entity_type="API_KEY",
                regex=(
                    cls.OPTIONAL_ESCAPED_QUOTE
                    + r"\b(?:[A-Za-z][A-Za-z0-9]*[_-])*"
                    + r"(?:api[_-]?key|client[_-]?secret|secret(?:_key)?)\b"
                    + cls.OPTIONAL_ESCAPED_QUOTE
                    + r"\s*(?:[:=]|=>)\s*"
                    + cls.OPTIONAL_ESCAPED_QUOTE
                    + r"(?P<secret>[A-Za-z0-9+/=_-]{16,})"
                    + cls.OPTIONAL_ESCAPED_QUOTE
                ),
                score=0.8,
                group_name="secret",
                validator=cls._is_probable_secret,
            ),
            SecretPattern(
                name="Labeled access token assignment",
                entity_type="ACCESS_TOKEN",
                regex=(
                    cls.OPTIONAL_ESCAPED_QUOTE
                    + r"\b(?:[A-Za-z][A-Za-z0-9]*[_-])*"
                    + r"(?:token|access[_-]?token|refresh[_-]?token|bearer[_-]?token)\b"
                    + cls.OPTIONAL_ESCAPED_QUOTE
                    + r"\s*(?:[:=]|=>)\s*"
                    + cls.OPTIONAL_ESCAPED_QUOTE
                    + r"(?P<secret>[A-Za-z0-9+/=_-]{16,})"
                    + cls.OPTIONAL_ESCAPED_QUOTE
                ),
                score=0.8,
                group_name="secret",
                validator=cls._is_probable_secret,
            ),
            SecretPattern(
                name="Connection string URI",
                entity_type="CONNECTION_STRING",
                regex=(
                    r"(?P<secret>\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|"
                    r"amqps?|kafka|sqlserver|mssql|snowflake)://[^\s'\"<>]+)"
                ),
                score=0.9,
                group_name="secret",
            ),
            SecretPattern(
                name="Connection string assignment",
                entity_type="CONNECTION_STRING",
                regex=(
                    cls.OPTIONAL_ESCAPED_QUOTE
                    + r"\b(?:connection[_ -]?string|dsn)\b"
                    + cls.OPTIONAL_ESCAPED_QUOTE
                    + r"\s*(?:[:=]|=>)\s*"
                    + cls.OPTIONAL_ESCAPED_QUOTE
                    + r"(?P<secret>[^\r\n'\"<>]{16,})"
                    + cls.OPTIONAL_ESCAPED_QUOTE
                ),
                score=0.85,
                group_name="secret",
                validator=cls._is_connection_string,
            ),
        ]

    @staticmethod
    def _is_bearer_token(candidate: str) -> bool:
        return ApiKeyRecognizer._is_probable_secret(candidate) and not ApiKeyRecognizer._is_jwt(candidate)

    @staticmethod
    def _is_jwt(candidate: str) -> bool:
        parts = candidate.split(".")
        if len(parts) != 3:
            return False
        return all(len(part) >= 8 for part in parts)

    @staticmethod
    def _is_connection_string(candidate: str) -> bool:
        lowered = candidate.lower()
        indicators = [
            "://",
            "accountkey=",
            "sharedaccesskey=",
            "sharedaccesssignature=",
            "password=",
            "pwd=",
            "user id=",
            "uid=",
            "server=",
            "data source=",
            "initial catalog=",
            "database=",
        ]
        return any(indicator in lowered for indicator in indicators)

    @staticmethod
    def _is_probable_secret(candidate: str) -> bool:
        if len(candidate) < 20:
            return False

        lowered = candidate.lower()
        placeholders = {
            "changeme",
            "example",
            "examplekey",
            "placeholder",
            "replace_me",
            "your_key_here",
        }
        if lowered in placeholders:
            return False

        if ApiKeyRecognizer.UUID_SHAPED_SECRET.fullmatch(candidate):
            return True

        if ApiKeyRecognizer.CR_TOKEN.fullmatch(candidate):
            return True

        if "://" in candidate:
            return False

        char_classes = 0
        if any(char.islower() for char in candidate):
            char_classes += 1
        if any(char.isupper() for char in candidate):
            char_classes += 1
        if any(char.isdigit() for char in candidate):
            char_classes += 1
        if any(not char.isalnum() for char in candidate):
            char_classes += 1

        unique_ratio = len(set(candidate)) / len(candidate)
        return char_classes >= 2 and unique_ratio >= 0.35
