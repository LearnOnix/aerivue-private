AERIVUE DEVICE APPROVAL — QUICK SETUP

FILES
- index.html       Existing Aerivue pending / waiting page, now connected to the API
- approved.html    Separate approved / unlocked page
- admin.html       Admin login + device dashboard
- server.js        Express + MongoDB API and static web server

REQUIREMENTS
- Node.js 18+
- MongoDB Atlas URI or local MongoDB

1) Put all four files in one folder.
2) Open terminal in that folder and run:
   npm init -y
   npm install express mongodb bcryptjs jsonwebtoken helmet express-rate-limit dotenv

3) Create a file named .env in the same folder:
   PORT=3000
   MONGODB_URI=mongodb+srv://YOUR_USER:YOUR_PASSWORD@YOUR_CLUSTER.mongodb.net/?retryWrites=true&w=majority
   DB_NAME=aerivue
   ADMIN_USERNAME=your-admin-username
   ADMIN_PASSWORD=use-a-long-unique-password
   JWT_SECRET=PASTE_A_RANDOM_SECRET_AT_LEAST_32_CHARACTERS_LONG

Generate JWT secret:
   node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"

4) Start:
   node server.js

5) Open:
   User gate: http://localhost:3000/
   Admin:     http://localhost:3000/admin.html

HOW IT WORKS
- A visitor gets a browser-local Aerivue device ID and secret key.
- Server creates a pending MongoDB record and an access code.
- Admin logs in and approves/rejects/revokes from the dashboard.
- Pending page checks status every 4 seconds and redirects to approved.html when approved.
- Approved page rechecks every 5 seconds and returns to the gate if access is revoked.

SECURITY NOTES
- Change the default-looking admin credentials to unique strong values.
- Keep .env private. Never upload it or paste it into public chats.
- Use HTTPS when deploying publicly.
- The browser device ID represents a browser profile, not a guaranteed physical hardware fingerprint.
- Clearing browser storage or using another browser creates a new device entry.
- Admin credentials are provisioned from .env on first startup. Changing ADMIN_PASSWORD in .env later does not overwrite an already-created MongoDB admin password; delete that admin document or implement a password rotation flow.
- This is a practical starter system; add backups and monitoring before using it for sensitive production access.
