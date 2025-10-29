# RDAP ETL Pipeline (Domain/IP/Entity Data → MongoDB)

This small project extracts RDAP records (domains, IPs, entities), enriches them with ingestion metadata, and loads them into MongoDB.

Project structure
```
rdap_etl_project/
├── rdap_etl/
│   ├── __init__.py
│   ├── config.py
│   ├── extract.py
│   ├── transform.py
│   └── load.py
├── main.py
├── .env.example
├── requirements.txt
└── README.md
```

Quickstart

1. Create a virtual environment and install dependencies:

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1; pip install -r requirements.txt
```

2. Copy the example env and edit values if needed:

```powershell
copy .env.example .env
# then edit .env in your editor
```

3. Run the ETL:

```powershell
python main.py
```

Notes

- The default queries are: domain `example.com`, ip `8.8.8.8`, entity `arin`.
- Use `.env` to configure a remote MongoDB server.
- To run repeatedly, schedule with cron (Linux) or Task Scheduler / Windows Scheduler.

Next steps (optional):

- Add Docker support (Dockerfile + docker-compose) to run MongoDB and the ETL container locally.
- Add unit tests and CI pipeline.
