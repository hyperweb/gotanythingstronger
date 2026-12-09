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

### 3. Email (Resend, no Go High Level needed)
The site sends every email itself over SMTP: sign-in links, seat request receipts, alerts to the host, invitations, referral alerts and "Who do you know?" asks.

1. Sign up at resend.com (free: 3,000 emails a month, 100 a day).
2. **Domains → Add domain →** `gotanythingstronger.ca`. Add the DNS records it shows in DigitalOcean **Networking → Domains**, then click Verify.
3. **API Keys → Create** (sending access). Copy the key.
4. On the droplet, `nano /etc/gas.env` and set:
   ```
   SMTP_URL=smtps://resend:YOUR_KEY@smtp.resend.com:465
   MAIL_FROM=Got Anything Stronger? <hello@gotanythingstronger.ca>
   REPLY_TO=carl@hyperweb.ca
   ```
   Then `systemctl restart gas`. Replies to any email go to REPLY_TO.

Without SMTP_URL, emails are written to the log (`journalctl -u gas`).

### 4. Go High Level (optional)
Only used to copy events into GHL. Set any of these webhook URLs in `/etc/gas.env`: `GHL_SEAT_WEBHOOK` (seat requests), `GHL_REFERRAL_WEBHOOK` (member referrals), `GHL_INVITE_WEBHOOK` (invites sent). `GHL_LOGIN_WEBHOOK` is only used for sign-in emails when SMTP isn't set.

### 5. Domains (DNS on DigitalOcean)
1. At Porkbun, set gotanythingstronger.ca's nameservers to `ns1.digitalocean.com`, `ns2.digitalocean.com`, `ns3.digitalocean.com`.
2. In DigitalOcean **Networking → Domains**, add gotanythingstronger.ca. The app spec's `domains` section then creates the records; SSL is automatic.
3. gotanythingstronger.com: keep it at Porkbun and use **URL Forwarding** (permanent, 301) to `https://gotanythingstronger.ca`.

### 6. First run
1. Open the site, click **Members**, enter `carl@hyperweb.ca` and use the emailed link. Host emails are set in `HOST_EMAILS` (comma-separated).
2. Go to **Back bar → Member access → Load the starter calls and topics**. That adds the Dec 10, Jan 14 and Feb 11 calls (4:00 to 5:30 pm Eastern) and the four starter topics.

## Calendar
Calls are the second Thursday of every month, 4:00 to 5:30 pm Eastern, generated automatically 12 months ahead. Saving a call in the Back bar overrides its time, theme or video link for that date. Subscribe feed: `/api/calendar.ics` (one call: `?date=2026-12-10`).

## Updating the droplet
Upload the new zip to `/root`, then run `bash /opt/gas/gotanythingstronger/update.sh`.

## Running it

- **New members.** "Save my seat" requests get an automatic receipt and alert the host. In Back bar → Seat requests, **Invite** lets you add a personal note and sends a branded invitation with a 7-day one-click sign-in link. **Invite someone** sends the same invitation to anyone.
- **Referrals.** Members refer people under Save a seat. The host gets an alert; **Approve** sends the invite, crediting the member who referred them.
- **Bulk outreach.** Back bar → Bulk outreach: paste up to 50 people (Name, email, optional personal line), edit the message and send. Each gets a personal email asking them to request a seat, with an unsubscribe link (CASL). Tracks sent, requested a seat and unsubscribed. LinkedIn copy for manual outreach sits in the same panel. Set `SENDER_ADDRESS` in `/etc/gas.env` to the mailing address you want in the footer.
- **Who do you know?** Post a gap in the Back bar. Members see it under Save a seat and, if ticked, get an email with a Refer button.
- **Signing in.** Only emails on the member list (or host list) receive a link. Anyone else gets the same "check your inbox" message, so the list can't be probed. Links work once and expire after 20 minutes; sessions last 60 days.
- **Who sees what.** Anyone: the site, the live vote, the next call. Members: the roster, RSVPs, bookings, asks and call notes. Hosts: seat requests (with emails), nominations, member access. Enforced on the server in `server/index.js` (`canRead` / `canWrite`).
- **Updates.** Push to `main` and App Platform redeploys automatically.

## Local testing
```
cd server && npm install && cd ..
HOST_EMAILS=carl@hyperweb.ca SERVE_STATIC=public node server/index.js
```
Open http://localhost:8080. With no `DATABASE_URL` it uses an in-memory store and prints sign-in links to the terminal.
