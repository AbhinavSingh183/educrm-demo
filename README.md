# EduCRM
Office-bound admissions CRM for the NOVA '26 AI Hackathon.

## Run
    pip install -r requirements.txt
    python app.py seed      # synthetic data (erases the old database)
    python app.py device    # prints a one-time link; open it
    python app.py           # start, then use the link

Users: meera (manager), ravi (team lead), priya, arjun, sana (counsellors). Demo password: demo-only-123.
For other office PCs set HOST=0.0.0.0 and OFFICE_NETS to your office range, and use the server's IP in the link.

## Architecture
```mermaid
flowchart LR
  PC[Registered office PC] --> Guard[Network, device and login checks] --> App[Flask app] --> DB[(SQLite)]
  Form[Enquiry form] --> Gateway
  Providers[Channel providers, simulated] -->|secret key| Gateway
  App --> Gateway --> DB
  App --> Audit[Hash-chained audit log] --> DB
```
## What is simulated
No real call, WhatsApp, SMS, email or video is sent. The gateway records each one on the student timeline.

Third-party code: Flask and its dependencies. Built with AI assistance (Claude).
Demo video: https://drive.google.com/file/d/1Zi60G3n93AawKJn7bCMmEZ_OLDHEgHuC/view?usp=sharing
