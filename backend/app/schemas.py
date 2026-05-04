from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class EncryptRequest(BaseModel):
    algorithm: Literal["rsa", "xor", "modular"]
    plaintext: str
    parameters: dict[str, Any] = Field(default_factory=dict)


class DecryptRequest(BaseModel):
    algorithm: Literal["rsa", "xor", "modular"]
    ciphertext: str
    parameters: dict[str, Any] = Field(default_factory=dict)


class AttackRequest(BaseModel):
    algorithm: Literal["rsa", "xor", "modular"]
    ciphertext: str
    parameters: dict[str, Any] = Field(default_factory=dict)


class AnalyzeRequest(BaseModel):
    algorithm: Literal["rsa", "xor", "modular"]
    ciphertext: str
    parameters: dict[str, Any] = Field(default_factory=dict)


class StrategyRequest(BaseModel):
    attacker_options: list[str] = Field(default_factory=list)
    defender_options: list[str] = Field(default_factory=list)
    payoff_matrix: list[list[float]] = Field(default_factory=list)


class BatchRequest(BaseModel):
    algorithm: Literal["rsa", "xor", "modular"]
    payloads: list[str]
    parameters: dict[str, Any] = Field(default_factory=dict)


class ExportRequest(BaseModel):
    format: Literal["json", "csv", "pdf"]
    payload: dict[str, Any]
    filename: str = "crypto-lab-report"


class AuthRegisterRequest(BaseModel):
    email: str
    password: str


class AuthLoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class HistoryItem(BaseModel):
    id: int
    user_id: int | None
    run_type: str
    algorithm: str
    input_text: str
    parameters: dict[str, Any]
    result: dict[str, Any]
    score: float | None
    created_at: datetime
