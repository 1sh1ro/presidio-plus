import logging
import os
from typing import List, Optional
from urllib.parse import urlsplit

import regex as re

from presidio_analyzer import (
    EntityRecognizer,
    LocalRecognizer,
    PatternRecognizer,
    RecognizerResult,
)

logger = logging.getLogger("presidio-analyzer")

REGEX_TIMEOUT_SECONDS = int(os.environ.get("REGEX_TIMEOUT_SECONDS", 60))


class InternalUrlRecognizer(LocalRecognizer):
    """
    Recognize sensitive URLs for company-related domains only.

    The recognizer intentionally avoids broad URL masking so public
    documentation links, third-party URLs and relative paths remain readable.
    Only hosts whose domain labels include specific company keywords, or
    repository URLs whose owner/repo identifiers include those keywords, are
    redacted by default.
    """

    SUPPORTED_ENTITY = "INTERNAL_URL"
    CONTEXT = [
        "url",
        "uri",
        "endpoint",
        "host",
        "domain",
    ]

    URL_REGEX = r"(?P<value>(?:git\+)?https?://[^\s<>'\"`\])}]+)"
    URL_FLAGS = re.IGNORECASE | re.MULTILINE

    INTERNAL_DOMAIN_KEYWORDS = (
        "mindverse",
        "midreal",
        "macaron",
        "mindlab",
    )

    GITHUB_RESERVED_SEGMENTS = {
        "",
        "about",
        "account",
        "blog",
        "codespaces",
        "collections",
        "contact",
        "customer-stories",
        "enterprise",
        "events",
        "explore",
        "features",
        "gist",
        "issues",
        "login",
        "marketplace",
        "mobile",
        "notifications",
        "organizations",
        "orgs",
        "pricing",
        "pulls",
        "readme",
        "resources",
        "search",
        "security",
        "settings",
        "signup",
        "site",
        "sponsors",
        "team",
        "teams",
        "topics",
        "trending",
        "users",
    }

    GITLAB_RESERVED_SEGMENTS = {
        "",
        "-",
        "admin",
        "dashboard",
        "explore",
        "groups",
        "help",
        "projects",
        "search",
        "users",
    }

    def __init__(
        self,
        internal_domain_keywords: Optional[List[str]] = None,
        internal_domain_suffixes: Optional[List[str]] = None,
        mask_all_urls: bool = False,
        mask_repo_urls: bool = False,
        context: Optional[List[str]] = None,
        supported_language: str = "en",
        supported_entity: str = SUPPORTED_ENTITY,
        name: Optional[str] = None,
    ):
        domain_keywords = (
            internal_domain_keywords
            if internal_domain_keywords is not None
            else internal_domain_suffixes
        )
        self.internal_domain_keywords = (
            tuple(keyword.lower() for keyword in domain_keywords)
            if domain_keywords
            else self.INTERNAL_DOMAIN_KEYWORDS
        )
        self.mask_all_urls = mask_all_urls
        self.mask_repo_urls = mask_repo_urls
        self._compiled_regex: Optional[re.Pattern] = None
        context = context if context else self.CONTEXT
        super().__init__(
            supported_entities=[supported_entity],
            supported_language=supported_language,
            name=name,
            context=context,
        )

    def load(self) -> None:
        """No-op; regex is compiled lazily."""

    def analyze(
        self,
        text: str,
        entities: List[str],
        nlp_artifacts=None,
    ) -> List[RecognizerResult]:
        if entities and self.supported_entities[0] not in entities:
            return []

        if not self._compiled_regex:
            self._compiled_regex = re.compile(self.URL_REGEX, flags=self.URL_FLAGS)

        results: List[RecognizerResult] = []
        try:
            matches = self._compiled_regex.finditer(text, timeout=REGEX_TIMEOUT_SECONDS)
        except TimeoutError:
            logger.warning(
                "Regex pattern '%s' timed out after %s seconds, skipping.",
                "Sensitive URL",
                REGEX_TIMEOUT_SECONDS,
                exc_info=True,
            )
            return results

        for match in matches:
            start, end = match.span("value")
            value = text[start:end]
            trimmed = value.rstrip(".,;:")
            end -= len(value) - len(trimmed)
            value = trimmed
            if not value:
                continue

            parsed = self._safe_split(value)
            if not parsed:
                continue

            should_mask = (
                self.mask_all_urls
                or self._is_internal_domain_url(parsed)
                or self._is_company_repo_url(parsed)
            )
            if self.mask_repo_urls and self._is_repo_url(parsed):
                should_mask = True

            if not should_mask:
                continue

            explanation = PatternRecognizer.build_regex_explanation(
                self.name,
                "Sensitive internal/repository URL",
                self.URL_REGEX,
                0.82,
                True,
                self.URL_FLAGS,
            )
            results.append(
                RecognizerResult(
                    entity_type=self.supported_entities[0],
                    start=start,
                    end=end,
                    score=0.82,
                    analysis_explanation=explanation,
                    recognition_metadata={
                        RecognizerResult.RECOGNIZER_NAME_KEY: self.name,
                        RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id,
                    },
                )
            )

        return EntityRecognizer.remove_duplicates(results)

    @staticmethod
    def _safe_split(value: str):
        try:
            return urlsplit(value)
        except ValueError:
            return None

    @staticmethod
    def _normalize_host(netloc: str) -> str:
        host = netloc.split("@")[-1]
        if ":" in host:
            host = host.split(":", 1)[0]
        return host.strip().strip(".").lower()

    def _is_internal_domain_url(self, parsed) -> bool:
        host = self._normalize_host(parsed.netloc)
        labels = [label for label in host.split(".") if label]
        return any(
            self._contains_company_keyword(label)
            for label in labels
        )

    def _is_company_repo_url(self, parsed) -> bool:
        identifiers = self._repo_identifiers(parsed)
        return any(self._contains_company_keyword(identifier) for identifier in identifiers)

    def _is_repo_url(self, parsed) -> bool:
        return bool(self._repo_identifiers(parsed))

    def _repo_identifiers(self, parsed) -> List[str]:
        host = self._normalize_host(parsed.netloc)
        segments = [segment for segment in parsed.path.split("/") if segment]

        if host == "github.com":
            if self._is_github_repo_path(segments):
                return [segments[0], self._normalize_repo_segment(segments[1])]
            return []
        if host == "raw.githubusercontent.com":
            if len(segments) >= 3 and all(self._looks_like_slug(part) for part in segments[:2]):
                return [segments[0], self._normalize_repo_segment(segments[1])]
            return []
        if host == "api.github.com":
            if (
                len(segments) >= 3
                and segments[0] == "repos"
                and all(self._looks_like_slug(part) for part in segments[1:3])
            ):
                return [segments[1], self._normalize_repo_segment(segments[2])]
            return []
        if host == "codeload.github.com":
            if len(segments) >= 2 and all(self._looks_like_slug(part) for part in segments[:2]):
                return [segments[0], self._normalize_repo_segment(segments[1])]
            return []
        if host == "gitlab.com":
            if self._is_gitlab_repo_path(segments):
                return [self._normalize_repo_segment(segment) for segment in segments[:2]]
            return []
        if host == "bitbucket.org":
            if len(segments) >= 2 and all(self._looks_like_slug(part) for part in segments[:2]):
                return [segments[0], self._normalize_repo_segment(segments[1])]
            return []
        return []

    def _is_github_repo_path(self, segments: List[str]) -> bool:
        if len(segments) < 2:
            return False
        owner, repo = segments[0], segments[1]
        if owner.lower() in self.GITHUB_RESERVED_SEGMENTS:
            return False
        return self._looks_like_slug(owner) and self._looks_like_slug(self._normalize_repo_segment(repo))

    def _is_gitlab_repo_path(self, segments: List[str]) -> bool:
        if len(segments) < 2:
            return False
        if segments[0].lower() in self.GITLAB_RESERVED_SEGMENTS:
            return False
        relevant = [self._normalize_repo_segment(segment) for segment in segments[:2]]
        return all(self._looks_like_slug(segment) for segment in relevant)

    @staticmethod
    def _strip_git_suffix(value: str) -> str:
        return value[:-4] if value.lower().endswith(".git") else value

    @staticmethod
    def _looks_like_slug(value: str) -> bool:
        return bool(re.fullmatch(r"[A-Za-z0-9._-]{1,100}", value))

    @classmethod
    def _normalize_repo_segment(cls, value: str) -> str:
        return cls._strip_git_suffix(value.split("@", 1)[0])

    def _contains_company_keyword(self, value: str) -> bool:
        lowered = value.lower()
        return any(keyword in lowered for keyword in self.internal_domain_keywords)
