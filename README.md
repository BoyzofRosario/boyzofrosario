# Boyz of Rosario — Real-Time Community Map Portal

A full-stack starter website using the uploaded Boyz of Rosario logo, inspired by the clean dark portal style of the reference site.

## Features
- Public landing page with Rosario, Batangas map.
- Member registration (no member password/login required).
- Admin-only sign-in at `/admin/login`.
- Admin dashboard for member approval/suspension/deletion.
- Real-time member location updates via Socket.IO after member consent and admin approval.
- Leaflet + OpenStreetMap map.
- SQLite database for admins and members.
- Responsive mobile/desktop design.
- Privacy-by-default: live member locations are not displayed on the public map.

## Run locally
1. Install Node.js 20+.
2. Copy `.env.example` to `.env` and change the admin password and session secret.
3. Run `npm install`.
4. Run `npm start`.
5. Open `http://localhost:3000`.

Default admin values in `.env.example` are for development only. Change them before deployment.

## Production notes
- Deploy behind HTTPS because browser geolocation requires a secure context outside localhost.
- Replace the in-memory session store with a persistent session store such as SQLite/Redis.
- Add email/OTP verification, password reset, audit logs, CSRF protection, stricter rate limits, and a proper consent/privacy policy before public launch.
- Configure an appropriate tile provider and review its usage policy before high-traffic production use.
- Do not expose the SQLite database file publicly.
