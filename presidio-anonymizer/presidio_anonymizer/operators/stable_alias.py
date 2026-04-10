from hashlib import sha256
from typing import Dict

from presidio_anonymizer.entities import InvalidParamError
from presidio_anonymizer.operators import Operator, OperatorType


class StableAlias(Operator):
    """
    Replace sensitive values with deterministic aliases.

    This is useful for internal project names where referential consistency is
    needed across a single document or dataset, but the original value should
    not be exposed.
    """

    def operate(self, text: str = None, params: Dict = None) -> str:
        params = params if params else {}
        prefix = params.get("prefix") or params.get("entity_type", "ALIAS")
        salt = params.get("salt", "")
        alias_length = params.get("alias_length", 10)
        wrap = params.get("wrap", True)
        template = params.get("template")

        digest = sha256(f"{salt}:{text}".encode("utf-8")).hexdigest()[:alias_length]
        alias = f"{prefix}_{digest.upper()}"

        if template:
            return template.format(
                alias=digest.upper(),
                entity_type=params.get("entity_type", "ALIAS"),
                prefix=prefix,
                text=text,
            )

        if wrap:
            return f"<{alias}>"
        return alias

    def validate(self, params: Dict = None) -> None:
        params = params if params else {}
        alias_length = params.get("alias_length", 10)
        if not isinstance(alias_length, int) or alias_length <= 0:
            raise InvalidParamError("alias_length must be a positive integer")

        template = params.get("template")
        if template is not None and not isinstance(template, str):
            raise InvalidParamError("template must be a string")

        salt = params.get("salt")
        if salt is not None and not isinstance(salt, str):
            raise InvalidParamError("salt must be a string")

    def operator_name(self) -> str:
        return "stable_alias"

    def operator_type(self) -> OperatorType:
        return OperatorType.Anonymize
