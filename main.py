# server/leadscore-api-py/main.py
import os, random, string, traceback
from datetime import datetime, timedelta
from typing import Optional, Dict

from fastapi import FastAPI, HTTPException, BackgroundTasks, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr
from passlib.hash import bcrypt
from sqlalchemy.orm import Session
from database import SessionLocal, engine, Base
from models import User

# ---------- database setup ----------
Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ---------- FastAPI app ----------
app = FastAPI(title="LeadScore Lite API - Auth")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------- pending verification ----------
PENDING: Dict[str, Dict] = {}

# ---------- helpers ----------
def generate_code(length=6):
    return "".join(random.choice(string.digits) for _ in range(length))

# ---------- request models ----------
class SignupIn(BaseModel):
    name: str
    phone: Optional[str] = ""
    userType: Optional[str] = "Internal"
    email: EmailStr
    password: str

class VerifyIn(BaseModel):
    email: EmailStr
    code: str

class LoginIn(BaseModel):
    email: EmailStr
    password: str

# ---------- auth endpoints ----------
@app.post("/auth/signup")
def signup(payload: SignupIn, background: BackgroundTasks, db: Session = Depends(get_db)):
    # Check if user exists in DB
    existing_user = db.query(User).filter(User.email == payload.email).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    # Pending verification
    code = generate_code()
    expires_at = datetime.utcnow() + timedelta(minutes=10)
    PENDING[payload.email.lower()] = {
        "code": code,
        "expires_at": expires_at.isoformat(),
        "payload": payload.dict()
    }

    # Here you can send email via background task
    # send_verification_email_background(background, payload.email, code)

    return {"ok": True, "message": "Verification code generated (or emailed)"}

@app.post("/auth/verify")
def verify(in_data: VerifyIn, db: Session = Depends(get_db)):
    rec = PENDING.get(in_data.email.lower())
    if not rec:
        raise HTTPException(status_code=400, detail="No pending verification")
    if rec["code"] != in_data.code.strip():
        raise HTTPException(status_code=400, detail="Invalid code")
    if datetime.utcnow() > datetime.fromisoformat(rec["expires_at"]):
        del PENDING[in_data.email.lower()]
        raise HTTPException(status_code=400, detail="Code expired")

    payload = rec["payload"]
    # Create user in DB
    new_user = User(
        name=payload["name"].strip(),
        email=payload["email"],
        password=bcrypt.hash(payload["password"]),
        phone=payload.get("phone",""),
        userType=payload.get("userType",""),
        createdAt=datetime.utcnow().isoformat()+"Z"
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    # Remove from pending
    del PENDING[in_data.email.lower()]

    return {"ok": True, "message": "User registered"}

@app.post("/auth/login")
def login(data: LoginIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == data.email).first()
    if not user or not bcrypt.verify(data.password, user.password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    safe = {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "phone": user.phone,
        "userType": user.userType,
        "createdAt": user.createdAt
    }
    return {"ok": True, "user": safe}

# ---------- test route ----------
@app.get("/")
def root():
    return {"message": "Backend running!"}
