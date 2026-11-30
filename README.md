# Reality Simulator

A business simulation website. Plan a small business (cafe, restaurant, salon, clinic, training center), estimate revenue, costs, profit and ROI, compare best/expected/worst scenarios, plan your budget and layout, and ask an AI consultant about your own numbers.

## Features

- Accounts with server-side login (passwords stored as salted scrypt hashes, HttpOnly session cookie)
- Business information, financial simulator, scenario comparison, budget allocation, design simulator
- AI Business Consultant powered by Google Gemini (key stays on the server)
- Demo checkout and payment (no real money; test card `4242 4242 4242 4242`, CVV `123`)
- Paid reports, consultant requests, "My Orders"
- Password-protected admin pages for orders and consultant requests
- Contact form, About, Privacy Policy and Terms pages

## Run it locally

Requires [Node.js](https://nodejs.org) 18 or newer.

```powershell
npm install
copy .env.example .env      # then open .env and fill in the values
npm start
```

Open http://localhost:3000

Without a `GEMINI_API_KEY` the AI page still works in a simple demo mode.

## Environment variables

| Name | Purpose |
| --- | --- |
| `GEMINI_API_KEY` | Google Gemini key (get one free at aistudio.google.com) |
| `ADMIN_PASSWORD` | Password for the admin pages. If empty, a temporary one is printed at startup |
| `GEMINI_MODEL` | Optional. Force a specific Gemini model |
| `PORT` | Optional. Defaults to 3000 |
| `NODE_ENV` | Set to `production` behind HTTPS to mark cookies as Secure |

## Project structure

- `server.js` - Express server: accounts, orders, consultant requests, admin, contact, AI
- `*.html` - the pages (plain HTML/JS)
- `data/` - JSON files created at runtime (ignored by git)

## Known limitations

- Payments are a demo. A real gateway (Paymob, Fawry, Stripe) is not connected yet.
- Data is stored in JSON files, which is fine for a demo or small project but should become a database before real traffic.
- Business project data (the simulator inputs) is kept in the user's browser.
- Sessions and rate limits for admin login are kept in memory.

## Security notes

Never commit `.env`. If a key is ever exposed, delete it in Google AI Studio and create a new one.

---

## بالعربي

موقع محاكاة للمشروعات الصغيرة. شغّليه محليًا بالأوامر:

```powershell
npm install
copy .env.example .env
npm start
```

بعد كده افتحي `.env` واكتبي مفتاح Gemini وباسورد الأدمن. ملف `.env` ممنوع يترفع على GitHub (متحط في `.gitignore`).
