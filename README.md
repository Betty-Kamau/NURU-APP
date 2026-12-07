# Nuru

Everything in this folder goes at the TOP of the GitHub repo (no sub-folders).

| File | What it is |
|---|---|
| index.html | the whole app |
| worker.js | the Nuru server: Google sign-in, saving, the shared community, photos |
| wrangler.jsonc | Cloudflare settings (name, database, Google Client ID, admin emails) |
| privacy.html, terms.html | Privacy Policy and Terms pages (linked from Google sign-in) |
| manifest.webmanifest, sw.js, icon-*.png, apple-touch-icon.png, favicon.png | install on phones and work offline |
| robots.txt, sitemap.xml | help Google Search find the site |
| _headers, .assetsignore | web settings; .assetsignore keeps worker.js, wrangler.jsonc and this file off the public site |

Cloudflare creates the database (D1, "nuru-db") on the first deploy. To update the app, replace index.html and commit.

## Payments (Paystack): M-Pesa PIN prompt and Visa/Mastercard, confirmed automatically

1. Create a Paystack account (paystack.com, Kenya) and add your KCB account as the payout account.
2. In Paystack → Settings → API Keys & Webhooks, copy the **Secret key** (starts with `sk_live_`).
3. In Cloudflare → Workers & Pages → nuru-app → Settings → Variables and Secrets, add a **Secret** named
   `PAYSTACK_SECRET_KEY` with that key. Do not put it on GitHub.
4. In Paystack, set the **Webhook URL** to `https://nuru-app.bettykamau333.workers.dev/api/pay/webhook`.
5. In Paystack → Settings → Preferences, turn on M-PESA and Card.

Until the secret is added, Nuru keeps using the Paybill and the code from the SMS. Bank transfers
(to the KCB account) and PayPal are confirmed by an admin in Admin Studio.
