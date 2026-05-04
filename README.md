# Cryptographic Playground & Cryptanalysis Lab

A premium full-stack cryptography research lab with real number-theory primitives, live encryption and decryption, attack simulation, strategy analysis, batch runs, exportable reports, and a premium scientific UI.

## Stack

- Frontend: React, Tailwind CSS, Framer Motion, Recharts, Vite
- Backend: FastAPI, SQLAlchemy, SQLite by default
- Compute: Python number-theory and cryptanalysis engines
- Export: JSON, CSV, PDF

## Features

- RSA-like public key workflow
- XOR symmetric workflow
- Custom modular cipher workflow
- Brute force, factorization, and leakage analysis
- Game-theory payoff simulation
- Batch experiments and history replay
- Auth with bearer tokens
- JSON, CSV, and PDF export

## Run the backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

## Run the frontend

```powershell
cd frontend
npm install
npm run dev
```

Set `VITE_API_BASE_URL` if your backend is not on `http://localhost:8000`.

## Test

```powershell
cd backend
pytest
```

## API

- `POST /encrypt`
- `POST /decrypt`
- `POST /attack`
- `POST /analyze`
- `POST /simulate-strategy`
- `POST /run-batch`
- `POST /export`
- `GET /history`
