import logging
import os
from dataclasses import dataclass
from typing import List, Optional

import regex as re

from presidio_analyzer import (
    EntityRecognizer,
    LocalRecognizer,
    PatternRecognizer,
    RecognizerResult,
)

logger = logging.getLogger("presidio-analyzer")

REGEX_TIMEOUT_SECONDS = int(os.environ.get("REGEX_TIMEOUT_SECONDS", 60))


@dataclass
class ProjectPattern:
    name: str
    regex: str
    score: float
    group_name: Optional[str] = None
    flags: int = re.IGNORECASE | re.MULTILINE
    requires_context: bool = False
    compiled_regex: Optional[re.Pattern] = None


class InternalProjectRecognizer(LocalRecognizer):
    """
    Recognize internal project identifiers such as labeled repo names and ticket ids.

    Generic bare project names are too ambiguous, so this recognizer focuses on:
    - Explicit labeled values such as ``repo=my-service`` or ``project: atlas-core``
    - Ticket-like IDs when nearby project management context exists
    - Optional org-specific deny lists provided in configuration
    """

    SUPPORTED_ENTITY = "INTERNAL_PROJECT"
    CONTEXT = [
        "project",
        "repo",
        "repository",
        "service",
        "application",
        "app",
        "jira",
        "ticket",
        "issue",
        "epic",
        "story",
        "namespace",
        "cluster",
        "bucket",
        "dataset",
    ]
    ISSUE_CONTEXT = [
        "jira",
        "ticket",
        "tickets",
        "issue",
        "issues",
        "epic",
        "epics",
        "story",
        "stories",
        "bug",
        "bugs",
    ]

    PROJECT_VALUE_BLACKLIST = {
        "dev",
        "prod",
        "production",
        "staging",
        "stage",
        "test",
        "local",
        "default",
        "main",
        "master",
        "true",
        "false",
        "null",
        "none",
        "str",
        "int",
        "float",
        "bool",
        "dict",
        "list",
        "set",
        "tuple",
        "optional",
        "any",
        "service",
        "project",
        "repo",
        "repository",
        "namespace",
        "dataset",
        "stream",
        "table",
        "index",
        "topic",
        "https",
        "http",
    }

    def __init__(
        self,
        patterns: Optional[List[ProjectPattern]] = None,
        deny_list: Optional[List[str]] = None,
        deny_list_score: float = 0.95,
        context: Optional[List[str]] = None,
        supported_language: str = "en",
        supported_entity: str = SUPPORTED_ENTITY,
        name: Optional[str] = None,
    ):
        self.patterns = patterns if patterns else self._create_default_patterns()
        self.deny_list = deny_list if deny_list else []
        self.deny_list_score = deny_list_score
        self.supported_entity = supported_entity
        context = context if context else self.CONTEXT
        super().__init__(
            supported_entities=[supported_entity],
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
        if entities and self.supported_entity not in entities:
            return []

        results: List[RecognizerResult] = []
        results.extend(self._analyze_patterns(text))
        results.extend(self._analyze_deny_list(text))
        return EntityRecognizer.remove_duplicates(results)

    def _analyze_patterns(self, text: str) -> List[RecognizerResult]:
        results: List[RecognizerResult] = []

        for pattern in self.patterns:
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
                value = text[start:end]
                label = match.groupdict().get("label")
                if not value or self._invalidate_value(value, label):
                    continue

                if pattern.requires_context and not self._has_issue_context(
                    text, start, end
                ):
                    continue
                if pattern.requires_context and self._is_issue_example(text, start):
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
                        entity_type=self.supported_entity,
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

        return results

    def _analyze_deny_list(self, text: str) -> List[RecognizerResult]:
        if not self.deny_list:
            return []

        escaped_terms = [re.escape(term) for term in self.deny_list]
        pattern = re.compile(
            r"(?:^|(?<=\W))(?P<value>" + "|".join(escaped_terms) + r")(?:(?=\W)|$)",
            flags=re.IGNORECASE | re.MULTILINE,
        )

        results: List[RecognizerResult] = []
        try:
            matches = pattern.finditer(text, timeout=REGEX_TIMEOUT_SECONDS)
        except TimeoutError:
            logger.warning(
                "Deny-list pattern timed out after %s seconds, skipping.",
                REGEX_TIMEOUT_SECONDS,
                exc_info=True,
            )
            return results

        for match in matches:
            start, end = match.span("value")
            explanation = PatternRecognizer.build_regex_explanation(
                self.name,
                "deny_list",
                pattern.pattern,
                self.deny_list_score,
                True,
                pattern.flags,
            )
            results.append(
                RecognizerResult(
                    entity_type=self.supported_entity,
                    start=start,
                    end=end,
                    score=self.deny_list_score,
                    analysis_explanation=explanation,
                    recognition_metadata={
                        RecognizerResult.RECOGNIZER_NAME_KEY: self.name,
                        RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id,
                    },
                )
            )

        return results

    @staticmethod
    def _create_default_patterns() -> List[ProjectPattern]:
        return [
            ProjectPattern(
                name="Labeled project or repo value",
                regex=(
                    r"\b(?P<label>project|repo(?:sitory)?|namespace)"
                    r"(?:[ \t]+(?:name|id|key))?\b"
                    r"[ \t]*[:=][ \t]*[\"']?(?P<value>[A-Za-z0-9][A-Za-z0-9._/-]{2,127})[\"']?"
                ),
                score=0.7,
                group_name="value",
            ),
            ProjectPattern(
                name="Labeled app or service identifier",
                regex=(
                    r"\b(?P<label>service|app(?:lication)?)"
                    r"(?:[ \t]+(?:name|id|key))?\b"
                    r"[ \t]*[:=][ \t]*[\"']?(?P<value>[A-Za-z0-9][A-Za-z0-9._/-]{2,127})[\"']?"
                ),
                score=0.65,
                group_name="value",
            ),
            ProjectPattern(
                name="Issue key with context",
                regex=r"(?P<value>\b[A-Z][A-Z0-9]{1,9}-\d{1,6}\b)",
                score=0.55,
                group_name="value",
                requires_context=True,
                flags=re.MULTILINE,
            ),
        ]

    @staticmethod
    def _get_match_span(match, group_name: Optional[str]) -> tuple[int, int]:
        if group_name:
            return match.span(group_name)
        return match.span()

    def _has_context(
        self,
        text: str,
        start: int,
        end: int,
        context_words: List[str],
        before_window: int = 40,
        after_window: int = 40,
    ) -> bool:
        surrounding_text = text[
            max(0, start - before_window) : min(len(text), end + after_window)
        ]
        lowered = surrounding_text.lower()
        return any(
            re.search(
                rf"\b{re.escape(context_word.lower())}\b",
                lowered,
                flags=re.IGNORECASE,
            )
            for context_word in context_words
        )

    def _has_issue_context(self, text: str, start: int, end: int) -> bool:
        return self._has_context(
            text,
            start,
            end,
            self.ISSUE_CONTEXT,
            before_window=32,
            after_window=0,
        )

    @staticmethod
    def _is_issue_example(text: str, start: int, window: int = 16) -> bool:
        prefix = text[max(0, start - window) : start].lower()
        return any(marker in prefix for marker in ("e.g.", "eg.", "example", "for example"))

    def _invalidate_value(self, value: str, label: Optional[str]) -> bool:
        lowered = value.lower()
        if lowered in self.PROJECT_VALUE_BLACKLIST:
            return True
        if len(value) < 3:
            return True
        if not any(char.isalpha() for char in value):
            return True
        if re.match(r"^[a-z][a-z0-9+.-]*://", value, flags=re.IGNORECASE):
            return True
        if value.startswith(("/", "~", "$")):
            return True

        normalized_label = (label or "").lower()
        if normalized_label in {"project", "repo", "repository", "namespace"}:
            return not self._looks_like_project_value(value)
        if normalized_label in {"service", "app", "application"}:
            return not self._looks_like_service_or_app_value(value)
        return False

    @staticmethod
    def _looks_like_project_value(value: str) -> bool:
        if any(separator in value for separator in "-/"):
            return True
        if "." in value or "_" in value:
            return False
        return bool(re.match(r"^[A-Za-z][A-Za-z0-9]{4,63}$", value))

    @staticmethod
    def _looks_like_service_or_app_value(value: str) -> bool:
        if re.match(r"^(?:cli|app|svc)_[A-Za-z0-9]{6,}$", value, flags=re.IGNORECASE):
            return True
        if any(separator in value for separator in "-/"):
            return True
        return False
