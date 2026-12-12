# hienntt93.github.io

Source of [hienntt93.github.io](https://hienntt93.github.io/): the profile page of Hien Nguyen, security engineer and researcher, and the home of Hien Nguyen Cybersecurity, an independent cybersecurity consultancy.

- Profile page: https://hienntt93.github.io/
- Consulting site (services, case studies, reports, blog): https://hienntt93.github.io/hien-cybersecurity/
- Contact: the email address on the profile page

## What is in this repository

There is no build step. Every file here is served as it is and can be opened at its path on the site, so only pages and the files they load belong here.

| Path | What it is |
|---|---|
| `index.html`, `favicon.ico`, `assets/front-page.css`, `assets/hn-icon.svg`, `assets/apple-touch-icon.png`, `assets/share.png` | The profile page, its stylesheet, its icons and the image shown when the page is shared |
| `assets/fonts/` | The profile page's typeface, Atkinson Hyperlegible Next, with its licence (SIL Open Font License 1.1) |
| `research/`, `styles.css`, `assets/visitor-track.js` | Research index, threat research series and write-ups, with the files they load |
| `hien-cybersecurity/` | The consulting site. It is built in another repository and copied here by an automated deploy, which replaces the whole folder each time. Do not edit it by hand |
| `robots.txt`, `sitemap.xml`, `sitemap-root.xml` | For search engines |
