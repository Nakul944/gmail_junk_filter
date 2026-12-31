# Gmail Junk Filter

A Gmail email-classification service that receives messages from n8n, parses the Gmail payload, evaluates configurable rules, and returns a risk score and category through FastAPI.

## Project structure

- `app/`: FastAPI entry point and Python application logic.
- `app/services/`: reputation and review workflows (future implementation).
- `config/`: application configuration.
- `data/keywords/`: keyword lists and special-sender rules.
- `data/state/`: local state placeholder before database migration.
- `tests/fixtures/`: sample Gmail payloads used by tests.

## Run locally

Install dependencies with `python -m pip install -r requirements.txt`.

Create a `.env` file in the repository root and set `API_KEY`.

Start the API from the repository root:

`uvicorn app.main:app --reload --host 0.0.0.0 --port 8000`

The n8n HTTP Request node can continue calling `POST /process-email` and sending the API key in the `X-API-Key` header.

## Run tests

`python -m pytest tests/ -v`

## Future database work

Database connection code, models, and migrations can be added under a dedicated `app/database/` package when PostgreSQL implementation begins. This layout separates API, rule logic, configuration, test fixtures, and service workflows without introducing a database dependency yet.
