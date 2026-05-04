from __future__ import annotations

from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from .auth import authenticate_user, create_access_token, get_current_user, hash_password
from .config import settings
from .database import Base, engine, get_db
from .models import User
from .schemas import (
    AnalyzeRequest,
    AttackRequest,
    AuthLoginRequest,
    AuthRegisterRequest,
    BatchRequest,
    DecryptRequest,
    EncryptRequest,
    ExportRequest,
    StrategyRequest,
    TokenResponse,
)
from .services.analysis import analyze_ciphertext, attack_ciphertext, benchmark_algorithm, simulate_strategy
from .services.crypto import (
    build_modular_key,
    generate_rsa_keypair,
    modular_decrypt,
    modular_encrypt,
    rsa_keypair_from_parameters,
    rsa_decrypt,
    rsa_encrypt,
    rsa_math_trace,
    rsa_strength_score,
    xor_decrypt,
    xor_encrypt,
)
from .services.exporters import export_payload
from .services.history import create_history_run, list_history_runs

app = FastAPI(title=settings.app_name)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup() -> None:
    Base.metadata.create_all(bind=engine)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/auth/register", response_model=TokenResponse)
def register_user(payload: AuthRegisterRequest, db: Session = Depends(get_db)) -> TokenResponse:
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=409, detail="User already exists")
    user = User(email=payload.email, hashed_password=hash_password(payload.password))
    db.add(user)
    db.commit()
    token = create_access_token(payload.email)
    return TokenResponse(access_token=token)


@app.post("/auth/login", response_model=TokenResponse)
def login_user(payload: AuthLoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user = authenticate_user(db, payload.email, payload.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return TokenResponse(access_token=create_access_token(user.email))


@app.post("/encrypt")
def encrypt(payload: EncryptRequest, db: Session = Depends(get_db), current_user: User | None = Depends(get_current_user)) -> dict[str, Any]:
    try:
        if payload.algorithm == "rsa":
            keypair = generate_rsa_keypair(bit_length=int(payload.parameters.get("key_bits", 32)))
            ciphertext = rsa_encrypt(payload.plaintext, keypair)
            result = {
                "ciphertext": ciphertext,
                "public_key": {"n": keypair.n, "e": keypair.e},
                "private_key": {"p": keypair.p, "q": keypair.q, "phi": keypair.phi, "d": keypair.d},
                "strength_score": rsa_strength_score(keypair),
                "math_trace": rsa_math_trace(payload.plaintext, keypair),
            }
        elif payload.algorithm == "xor":
            key = str(payload.parameters.get("key", "lab-key"))
            ciphertext = xor_encrypt(payload.plaintext, key)
            result = {"ciphertext": ciphertext, "key_hint": len(key), "strength_score": min(1.0, len(key) / 16)}
        else:
            key = build_modular_key(
                modulus=int(payload.parameters.get("modulus", 257)),
                a=int(payload.parameters.get("a", 3)),
                b=int(payload.parameters.get("b", 7)),
            )
            ciphertext = modular_encrypt(payload.plaintext, key)
            result = {"ciphertext": ciphertext, "parameters": payload.parameters, "strength_score": 0.65}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    create_history_run(
        db,
        user_id=current_user.id if current_user else None,
        run_type="encrypt",
        algorithm=payload.algorithm,
        input_text=payload.plaintext,
        parameters=payload.parameters,
        result=result,
        score=float(result["strength_score"]),
    )
    return result


@app.post("/decrypt")
def decrypt(payload: DecryptRequest, db: Session = Depends(get_db), current_user: User | None = Depends(get_current_user)) -> dict[str, Any]:
    try:
        if payload.algorithm == "rsa":
            keypair = rsa_keypair_from_parameters(payload.parameters)
            plaintext = rsa_decrypt(payload.ciphertext, keypair)
        elif payload.algorithm == "xor":
            plaintext = xor_decrypt(payload.ciphertext, str(payload.parameters.get("key", "lab-key")))
        else:
            key = build_modular_key(
                modulus=int(payload.parameters.get("modulus", 257)),
                a=int(payload.parameters.get("a", 3)),
                b=int(payload.parameters.get("b", 7)),
            )
            plaintext = modular_decrypt(payload.ciphertext, key)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    result = {"plaintext": plaintext}
    create_history_run(
        db,
        user_id=current_user.id if current_user else None,
        run_type="decrypt",
        algorithm=payload.algorithm,
        input_text=payload.ciphertext,
        parameters=payload.parameters,
        result=result,
    )
    return result


@app.post("/attack")
def attack(payload: AttackRequest, db: Session = Depends(get_db), current_user: User | None = Depends(get_current_user)) -> dict[str, Any]:
    result = attack_ciphertext(payload.algorithm, payload.ciphertext, payload.parameters)
    create_history_run(
        db,
        user_id=current_user.id if current_user else None,
        run_type="attack",
        algorithm=payload.algorithm,
        input_text=payload.ciphertext,
        parameters=payload.parameters,
        result=result,
        score=result.get("success_probability"),
    )
    return result


@app.post("/analyze")
def analyze(payload: AnalyzeRequest, db: Session = Depends(get_db), current_user: User | None = Depends(get_current_user)) -> dict[str, Any]:
    result = analyze_ciphertext(payload.algorithm, payload.ciphertext, payload.parameters)
    create_history_run(
        db,
        user_id=current_user.id if current_user else None,
        run_type="analyze",
        algorithm=payload.algorithm,
        input_text=payload.ciphertext,
        parameters=payload.parameters,
        result=result,
        score=result.get("strength_score"),
    )
    return result


@app.post("/simulate-strategy")
def strategy(payload: StrategyRequest) -> dict[str, Any]:
    return simulate_strategy(payload.attacker_options, payload.defender_options, payload.payoff_matrix)


@app.post("/run-batch")
def run_batch(payload: BatchRequest, db: Session = Depends(get_db), current_user: User | None = Depends(get_current_user)) -> dict[str, Any]:
    runs = [benchmark_algorithm(payload.algorithm, item, payload.parameters) for item in payload.payloads]
    for item, result in zip(payload.payloads, runs, strict=False):
        create_history_run(
            db,
            user_id=current_user.id if current_user else None,
            run_type="batch",
            algorithm=payload.algorithm,
            input_text=item,
            parameters=payload.parameters,
            result=result,
        )
    return {"runs": runs, "count": len(runs)}


@app.post("/export")
def export_report(payload: ExportRequest) -> dict[str, Any]:
    return export_payload(payload.format, payload.payload, payload.filename)


@app.get("/history")
def history(limit: int = 100, db: Session = Depends(get_db), current_user: User | None = Depends(get_current_user)) -> list[dict[str, Any]]:
    if current_user is None:
        raise HTTPException(status_code=401, detail="Authentication required for history")
    entries = list_history_runs(db, limit=limit, user_id=current_user.id if current_user else None)
    return [
        {
            "id": entry.id,
            "user_id": entry.user_id,
            "run_type": entry.run_type,
            "algorithm": entry.algorithm,
            "input_text": entry.input_text,
            "parameters": entry.parameters,
            "result": entry.result,
            "score": entry.score,
            "created_at": entry.created_at,
        }
        for entry in entries
    ]
