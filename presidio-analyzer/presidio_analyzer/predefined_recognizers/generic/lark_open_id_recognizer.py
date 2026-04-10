from typing import List, Optional

from presidio_analyzer import Pattern, PatternRecognizer


class LarkOpenIdRecognizer(PatternRecognizer):
    """
    Recognize Feishu/Lark open IDs.

    ``ou_`` identifiers are stable user/account identifiers which can expose
    internal directory records. The pattern stays narrow to avoid matching
    generic underscored strings.
    """

    OPEN_ID = Pattern(
        "Lark open id",
        r"\bou_[a-z0-9]{16,64}\b",
        0.95,
    )

    PATTERNS = [OPEN_ID]

    CONTEXT = [
        "feishu",
        "lark",
        "open_id",
        "openid",
        "userOpenId",
        "creator",
        "owner",
        "assignee",
        "token found for",
    ]

    def __init__(
        self,
        patterns: Optional[List[Pattern]] = None,
        context: Optional[List[str]] = None,
        supported_language: str = "en",
        supported_entity: str = "LARK_OPEN_ID",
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
