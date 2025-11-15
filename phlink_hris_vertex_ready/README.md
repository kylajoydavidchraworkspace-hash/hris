
PHLink HRIS Vertex-ready package (SQLite, full UI demo)

How to use:
- This package is a demo-ready HRIS backend + simple HR/Employee static portals.
- It uses SQLite (./data/hris.db). Admin verification codes are written to ./data/admin_codes.log.
- To run locally:
  - npm install
  - npm start
- Endpoints:
  - POST /api/auth/signup
  - POST /api/auth/login
  - POST /api/admin-verification/request
  - POST /api/admin-verification/verify
  - POST /api/biometrics/webhook
  - GET /api/health
  - GET /hr (HR portal static page)
  - GET /employee (Employee portal static page)

Important:
- This package does NOT send emails unless SMTP env vars are provided.
- Admin verification codes are always written to ./data/admin_codes.log for retrieval by the admin.
- For production deployment on Vertex AI: upload zip, build container, deploy; ensure environment variables (JWT_SECRET, WEBHOOK_SECRET, ADMIN_VERIF_EMAIL) are configured in Vertex.
