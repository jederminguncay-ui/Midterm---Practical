from fastapi import FastAPI, Depends, HTTPException
from sqlmodel import Session, select
from database import create_db, get_session
from models import User
from security import hash_password, verify_password

app = FastAPI()

@app.on_event("startup")
def on_startup():
    create_db()

@app.post("/register")
def register(
    username: str,
    password: str,
    session: Session = Depends(get_session)
):
    user_exist = session.exec(
        select(User).where(User.username == username)
    ).first()

    if user_exist:
        raise HTTPException(
            status_code=400,
            detail="Usuario ya existe"
        )
    new_user = User(
        username=username,
        hashed_password=hash_password(password)
    )
    session.add(new_user)
    session.commit()
    session.refresh(new_user)
    return {"message": "Usuario registrado"}

@app.post("/login")
def login(
    username: str,
    password: str,
    session: Session = Depends(get_session)
):
    user = session.exec(
        select(User).where(User.username == username)
    ).first()
    if not user:
        raise HTTPException(
            status_code=404,
            detail="Usuario no encontrado"
        )
    if not verify_password(password, user.hashed_password):
        raise HTTPException(
            status_code=401,
            detail="Contraseña incorrecta"
        )
    return {"message": "Login exitoso"}
