# ops-dashboard

Password-gated operational dashboard, served via GitHub Pages.

The published `index.html` is the dashboard content **encrypted with AES-256-GCM**;
the original plaintext HTML is never committed.

## How it works

`encrypt.js` reads a source HTML file and a password, then:

1. Generates a random 16-byte salt + 12-byte IV
2. Derives a 256-bit AES key via **PBKDF2-SHA256, 600,000 iterations**
3. Encrypts the source HTML with **AES-256-GCM** (authenticated)
4. Embeds the resulting blob into a self-contained `index.html` that includes a
   password-input gate and an in-browser decryptor using `crypto.subtle`

Without the correct password, only the gate UI and an opaque base64 blob are
visible. With it, the page decrypts in-browser and renders the dashboard inside
a full-viewport iframe.

## Re-encrypting (when the dashboard data changes)

Keep the plaintext HTML **outside this repo** (e.g. under
`D:\Projects\web\民生运营\`), then:

```sh
node encrypt.js "<absolute-path-to-source.html>" "<password>" index.html
git add index.html
git commit -m "Update dashboard data"
git push
```

GitHub Pages will redeploy automatically.

## Notes

- Password should be long enough that offline brute force is impractical.
  An 8-char alphanumeric password gets ~10⁸ seconds of work at PBKDF2 600k iter
  on a single GPU — adequate for moderately sensitive data, but ≥16 chars random
  is strongly preferred.
- Forgetting the password means the data cannot be recovered from `index.html`.
  Keep both the password and the original HTML in a safe place.
