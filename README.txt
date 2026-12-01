FLY WINGS SIMULATORS — STANDALONE ERP PORTAL
============================================

This is a self-hosted web application. It does NOT use SharePoint.
It includes a Python/Flask web server and an SQLite database.

FEATURES
- First-run administrator setup (you choose the first user ID and password)
- Password hashing (Werkzeug PBKDF2)
- Individual employee accounts
- Department-level data visibility
- Admin account management and deactivation
- Work item register, status updates and due dates
- HR, Finance, Flight Operations, Training, Maintenance, Procurement,
  Sales & Enquiries, IT Support and Administration module pages
- Basic audit trail
- Company logo included
- Responsive mobile and desktop interface

REQUIREMENTS
- Python 3.10+
- Internet connection for the initial pip install of Flask and Werkzeug

WINDOWS QUICK START
1. Extract this ZIP to a folder.
2. Open Command Prompt in that folder.
3. Run:  py -m venv .venv
4. Run:  .venv\Scripts\activate
5. Run:  pip install -r requirements.txt
6. Run:  py app.py
7. Open browser: http://127.0.0.1:5000/setup
8. Create your own administrator user ID and password.
9. Sign in at: http://127.0.0.1:5000/login
10. From Employee logins, create separate employee accounts for each department.

MAC / LINUX QUICK START
1. Extract the ZIP and open a terminal in the folder.
2. Run: python3 -m venv .venv
3. Run: source .venv/bin/activate
4. Run: pip install -r requirements.txt
5. Run: python app.py
6. Open http://127.0.0.1:5000/setup

IMPORTANT PRODUCTION NOTES
- The app binds to 127.0.0.1 by default, so it is local-only.
- To make it available to employees over the internet or company network,
  deploy it to a server/VPS with HTTPS and a production WSGI server/reverse proxy.
- Set a stable random FW_ERP_SECRET environment variable before deployment.
- Set FW_ERP_HTTPS=1 when served behind HTTPS.
- Back up fly_wings_erp.db regularly.
- This starter ERP is a functional foundation, not a full SAP replacement.
  Modules such as payroll, statutory accounting, DGCA workflows, aircraft
  maintenance compliance, inventory valuation, approvals and integrations
  need company-specific requirements and validation before operational use.
- Change/rotate all credentials through a controlled admin process.
