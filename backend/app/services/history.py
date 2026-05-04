from __future__ import annotations

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..models import HistoryRun


def create_history_run(
    db: Session,
    *,
    user_id: int | None,
    run_type: str,
    algorithm: str,
    input_text: str,
    parameters: dict,
    result: dict,
    score: float | None = None,
) -> HistoryRun:
    item = HistoryRun(
        user_id=user_id,
        run_type=run_type,
        algorithm=algorithm,
        input_text=input_text,
        parameters=parameters,
        result=result,
        score=score,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return item


def list_history_runs(db: Session, limit: int = 100, user_id: int | None = None) -> list[HistoryRun]:
    query = select(HistoryRun).order_by(desc(HistoryRun.created_at)).limit(limit)
    if user_id is not None:
        query = query.where(HistoryRun.user_id == user_id)
    return list(db.scalars(query).all())
