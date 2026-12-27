# Auren website

Public marketing site for **Auren** — the last-mile guardrail for AI agents.

- **Stack:** pure static HTML + CSS + JS. No frameworks, no build step, no external fonts. Matches the desktop app's light-instrument design language (paper ground, hairline rules, deep pine signal, system typography).
- **Files:** `index.html` (copy + structure), `styles.css` (theme), `script.js` (menu, scrollspy, OS-aware download highlight, live gate simulator, download guidance).
- **Vercel:** lives in the `auren-web` root directory of the `yuvaang13/Auren` repository and deploys to `aurenfr.vercel.app`.
- **Analytics:** Vercel Web Analytics is enabled on the `auren` project; `index.html` loads the plain-HTML tracking script (`https://cdn.vercel-insights.com/v1/script.js`), the static equivalent of `@vercel/analytics`'s `<Analytics/>` component.

## Preview

```bash
python3 -m http.server 8080
# open http://127.0.0.1:8080
```

## Download buttons

Both buttons link straight at release assets on `yuvaang13/Auren` (click = download starts):

- Mac (Apple Silicon) → `https://github.com/yuvaang13/Auren/releases/download/v0.5.0/auren-0.5.0-arm64.dmg`
- Mac (Intel, in FAQ) → `https://github.com/yuvaang13/Auren/releases/download/v0.5.0/auren-0.5.0-x64.dmg`
- Windows installer → `https://github.com/yuvaang13/Auren/releases/download/v0.5.0/auren-0.5.0-setup.exe`
- Windows portable (on the release page) → `https://github.com/yuvaang13/Auren/releases/download/v0.5.0/auren-0.5.0-portable.exe`

When cutting a new version, upload the new installers to a new GitHub Release and update the `href`s in `index.html`.
