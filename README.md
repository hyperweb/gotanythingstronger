# Got Anything Stronger?

The site and members' app for gotanythingstronger.ca, running entirely on DigitalOcean: one small Node app serves the site and the members' API, backed by a managed Postgres database. Everything runs in the Toronto region. No Google or Claude accounts involved.

## What's in here

| Path | What it is |
| --- | --- |
| `public/index.html` | The whole site and members' app |
| `public/js/backend.js` | Connects the page to the API. No edits needed |
| `public/*.mp4`, `*.jpg`, icons | Videos, still frames, favicon and app icons |
| `server/index.js` | The API: data, access rules, email-link sign-in |
| `.do/app.yaml` | App Platform settings (region, database, domains, env vars) |

## Cost

About **US$12 a month**: $5 for the app container (512 MB) and $7 for the dev Postgres database. Upgrade the database to a production cluster later if the group grows; for a members' group this size the dev database is plenty.

## Setup

### 1. GitHub
Create a private repo, e.g. `hyperweb/gotanythingstronger`, and push this folder to it. Update the `repo:` line in `.do/app.yaml` if the name differs.

### 2. Create the app
DigitalOcean → **Apps → Create App → GitHub** → pick the repo. App Platform finds `.do/app.yaml` and sets up the web service, the database and the domains. Alternatively: `doctl apps create --spec .do/app.yaml`.

### 3. Sign-in emails (pick one)
Members sign in with a one-time link sent by email, so the app needs a way to send it.

- **Option A, Go High Level (recommended, uses your stack).** Create a workflow with an **Inbound Webhook** trigger. Put its URL in `GHL_LOGIN_WEBHOOK`. The app posts `email` and `login_link`. Add a **Send Email** action to `{{contact.email}}` with a button linking to the `login_link` value, sent from your `mail.gotanythingstronger.ca` sending domain.
- **Option B, SMTP.** Set `SMTP_URL`, e.g. `smtps://resend:API_KEY@smtp.resend.com:465` (Resend's free tier is plenty) or any SMTP service. Set `MAIL_FROM` to a verified sender.

Without either, sign-in links are only written to the app logs, which is handy for a first test.

### 4. Seat requests to Go High Level (optional)
Create a second **Inbound Webhook** workflow and put its URL in `GHL_SEAT_WEBHOOK`. Each "Save my seat" request posts `name`, `agency`, `role`, `size`, `discipline`, `linkedin`, `email`, `source`. Suggested actions: create or update contact, tag `gas-seat-request`, notify Carl. Requests also save to the database and show in the Back bar either way.

Set the env vars under the app's **Settings → web → Environment Variables**, then redeploy.

### 5. Domains (DNS on DigitalOcean)
1. At Porkbun, set gotanythingstronger.ca's nameservers to `ns1.digitalocean.com`, `ns2.digitalocean.com`, `ns3.digitalocean.com`.
2. In DigitalOcean **Networking → Domains**, add gotanythingstronger.ca. The app spec's `domains` section then creates the records; SSL is automatic.
3. gotanythingstronger.com: keep it at Porkbun and use **URL Forwarding** (permanent, 301) to `https://gotanythingstronger.ca`.

### 6. First run
1. Open the site, click **Members**, enter `carl@hyperweb.ca` and use the emailed link. Host emails are set in `HOST_EMAILS` (comma-separated).
2. Go to **Back bar → Member access → Load the starter calls and topics**. That adds the Dec 10, Jan 14 and Feb 11 calls (4:00 to 5:30 pm Eastern) and the four starter topics.

## Running it

- **New members.** "Save my seat" requests show in Back bar → Seat requests. **Invite** adds the email to the member list; then send your personal invite. You can also add emails directly under Member access.
- **Signing in.** Only emails on the member list (or host list) receive a link. Anyone else gets the same "check your inbox" message, so the list can't be probed. Links work once and expire after 20 minutes; sessions last 60 days.
- **Who sees what.** Anyone: the site, the live vote, the next call. Members: the roster, RSVPs, bookings, asks and call notes. Hosts: seat requests (with emails), nominations, member access. Enforced on the server in `server/index.js` (`canRead` / `canWrite`).
- **Updates.** Push to `main` and App Platform redeploys automatically.

## Local testing
```
cd server && npm install && cd ..
HOST_EMAILS=carl@hyperweb.ca SERVE_STATIC=public node server/index.js
```
Open http://localhost:8080. With no `DATABASE_URL` it uses an in-memory store and prints sign-in links to the terminal.
