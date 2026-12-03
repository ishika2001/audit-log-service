"""Request models. `extra="forbid"` means a caller-supplied timestamp is rejected (422)."""
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    eventType: str = Field(min_length=1, max_length=128)
    actorId: str = Field(min_length=1, max_length=256)
    resourceType: str = Field(min_length=1, max_length=128)
    resourceId: str = Field(min_length=1, max_length=256)
    payload: dict[str, Any]
    # Top-level payload keys that hold sensitive data and may be redacted later.
    sensitiveFields: list[str] = Field(default_factory=list)


class RedactIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fields: list[str] = Field(min_length=1)
