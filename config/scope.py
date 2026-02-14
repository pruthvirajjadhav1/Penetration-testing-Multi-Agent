"""
Scope and authorization configuration.
Only targets in scope should be tested. User is responsible for having proper authorization.
"""
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field


class ScopeConfig(BaseModel):
    """Defines what is in scope for the penetration test."""

    targets: list[str] = Field(
        ...,
        description="List of targets (hostnames or IPs) explicitly authorized for testing",
    )
    allowed_ports: Optional[list[int]] = Field(
        default=None,
        description="If set, only these ports are in scope. None = all ports.",
    )
    contact_email: Optional[str] = Field(
        default=None,
        description="Contact email for the company receiving the report",
    )
    company_name: Optional[str] = Field(
        default=None,
        description="Name of the company for the report",
    )
    authorization_notes: Optional[str] = Field(
        default=None,
        description="e.g. 'Authorized via contract #X on 2024-01-15'",
    )

    def is_in_scope(self, target: str) -> bool:
        """Check if a target is in scope."""
        return target in self.targets

    def is_port_in_scope(self, port: int) -> bool:
        if self.allowed_ports is None:
            return True
        return port in self.allowed_ports


def load_scope_from_file(path: Path) -> ScopeConfig:
    import json
    data = path.read_text()
    return ScopeConfig.model_validate(json.loads(data))
