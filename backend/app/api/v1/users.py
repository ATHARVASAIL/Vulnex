import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.schemas.auth import UserCreateIn, UserOut, UserUpdateIn
from app.schemas.collaboration import UserCreatedOut
from app.services import team
from app.services import users as svc

router = APIRouter(prefix="/users", tags=["users"], dependencies=AUTHENTICATED)


@router.get("", response_model=list[UserOut])
def list_users(request: Request, include_inactive: bool = False, db: Session = Depends(get_db)):
    return svc.list_users(db, request.state.principal, include_inactive=include_inactive)


@router.post("", response_model=UserCreatedOut, status_code=201)
def create_user(body: UserCreateIn, request: Request, db: Session = Depends(get_db)):
    out = team.create(db, request.state.principal, body)
    db.commit()
    return out


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: uuid.UUID, body: UserUpdateIn, request: Request, db: Session = Depends(get_db)
):
    user = svc.admin_update_user(db, request.state.principal, user_id, body)
    db.commit()
    return user
