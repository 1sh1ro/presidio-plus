from typing import List, Optional

from presidio_analyzer import Pattern, PatternRecognizer


class InternalPathRecognizer(PatternRecognizer):
    """
    Recognize local absolute filesystem paths which often leak user or workspace data.

    The patterns intentionally focus on strong absolute path shapes such as
    home directories, common workspace roots, Windows drive paths and UNC
    shares to avoid matching relative paths or generic URL paths.
    """

    HOME_PATH = Pattern(
        "Unix home path",
        r"(?<![A-Za-z0-9.:])(?:~|\$HOME|\$\{HOME\}|/(?:Users|home)/[A-Za-z0-9._-]+|/root)(?:/[^\s'\":;,()<>{}\[\]]+)+/?",
        0.9,
    )
    SYSTEM_PATH = Pattern(
        "Unix workspace path",
        r"(?<![A-Za-z0-9.:])/(?:opt|srv|var|etc|mnt|Volumes|private|tmp|workspace|workspaces|repo|repos|project|projects|vePFS-[A-Za-z0-9._-]+)(?:/[^\s'\":;,()<>{}\[\]]+)+/?",
        0.75,
    )
    RELATIVE_PATH = Pattern(
        "Relative path",
        r"(?<![A-Za-z0-9.:/@-])(?:\./|\.\./)+(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9.][A-Za-z0-9._-]*",
        0.72,
    )
    REPO_FILE_PATH = Pattern(
        "Repo-relative file path",
        r"(?<![A-Za-z0-9.:/@-])(?:[A-Za-z0-9._-]+/){1,8}[A-Za-z0-9][A-Za-z0-9._-]*\.[A-Za-z0-9][A-Za-z0-9._-]{0,15}\b",
        0.68,
    )
    REPO_DEEP_PATH = Pattern(
        "Repo-relative deep path",
        r"(?<![A-Za-z0-9.:/@-])(?:[A-Za-z0-9._-]+/){2,8}[A-Za-z0-9][A-Za-z0-9._-]*",
        0.66,
    )
    WINDOWS_PATH = Pattern(
        "Windows path",
        r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)+[^\\/:*?\"<>|\r\n]*",
        0.85,
    )
    UNC_PATH = Pattern(
        "UNC path",
        r"\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9.$_-]+(?:\\[^\\/:*?\"<>|\r\n]+)+",
        0.85,
    )

    PATTERNS = [
        HOME_PATH,
        SYSTEM_PATH,
        WINDOWS_PATH,
        UNC_PATH,
    ]

    CONTEXT = [
        "path",
        "file",
        "folder",
        "directory",
        "workspace",
        "checkout",
        "repo",
        "repository",
        "mount",
        "config",
    ]

    def __init__(
        self,
        patterns: Optional[List[Pattern]] = None,
        context: Optional[List[str]] = None,
        supported_language: str = "en",
        supported_entity: str = "INTERNAL_PATH",
        name: Optional[str] = None,
    ):
        patterns = patterns if patterns else self.PATTERNS
        context = context if context else self.CONTEXT
        super().__init__(
            supported_entity=supported_entity,
            patterns=patterns,
            context=context,
            supported_language=supported_language,
            name=name,
        )

    def invalidate_result(self, pattern_text: str) -> bool:
        """Reject malformed or URL-like matches."""
        normalized = pattern_text.strip()
        if "://" in normalized:
            return True
        if normalized.startswith("//"):
            return True
        if normalized.startswith("../") and normalized.count("/") < 2:
            return True
        if normalized.startswith("./") and "/" not in normalized[2:] and "." not in normalized[2:]:
            return True
        if "/" in normalized and normalized.count("/") < 2:
            tail = normalized.rsplit("/", 1)[-1]
            if "." not in tail and not normalized.startswith(("./", "../")):
                return True
        if "\\" in normalized and normalized.count("\\") < 2:
            return True
        return False
