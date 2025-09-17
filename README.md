# MarHix GRC Platform - POC

## Overview
Centralized security compliance platform for NIS2 requirements monitoring Windows endpoints via osquery/Fleet.

## Quick Start

### Prerequisites
- Docker Desktop with WSL2
- Python 3.11+
- Node.js 18+ LTS
- Git

### Setup Instructions

1. **Start Infrastructure**
```bash
# In WSL2 Ubuntu
cd ~/marhix-grc-platform
docker-compose up -d

# Check services are running
docker-compose ps
```

2. **Setup Backend**
```bash
cd backend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run database migrations (after creating them)
alembic upgrade head

# Start FastAPI
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

3. **Setup Frontend**
```bash
cd frontend
npm install
npm start
```

4. **Access Services**
- Fleet UI: http://localhost:8080
- Backend API: http://localhost:8000/docs
- Frontend: http://localhost:3000
- PostgreSQL: localhost:5432
- Redis: localhost:6379

## Project Structure
```
marhix-grc-platform/
├── backend/          # FastAPI backend
├── frontend/         # React dashboard
├── docker/           # Docker configurations
├── data/            # Docker volumes
├── scripts/         # Utility scripts
└── docs/            # Documentation
```

## Development Workflow
1. Make changes in your feature branch
2. Test locally with Docker
3. Push to Git for review
4. Deploy to staging after approval

## Security Note
Never commit `.env` files or credentials to Git!
