# Owner Portal Photo Gallery

## Required Cloudflare setup (one-time)
1. Create an R2 bucket (for example `rk-wedding-photos`). R2 may require enabling billing.
2. In Cloudflare Pages > Settings > Bindings add an **R2 bucket binding** named `GALLERY_BUCKET` pointing to that bucket. Redeploy.
3. The `gallery_photos` table has already been created and verified in production D1 with seven columns. No further SQL is required. **Do not delete or reset your existing database.**
4. Deploy this complete project through GitHub integration (not static-only direct upload).
5. Sign into Host Portal. Upload JPEG/PNG/WebP/AVIF photos (max 8 MB each), choose up to three featured photos, or remove photos.

Uploaded files are stored in R2, metadata and featured choices in D1. The homepage shows only selected featured photos; the full gallery shows every uploaded photo. If none are featured, the homepage keeps the coming-soon placeholders. The previous static `public/gallery/photos.json` is no longer used.

Security: Owner endpoints require the existing host login; consider stronger host passphrases and MFA/Cloudflare Access. Avoid uploading sensitive/private photos.


## Separate owner gallery page
Sign in to the Host Portal on the homepage, then click **Open Gallery Manager**. This opens `/owner-gallery.html` with the existing host session. The gallery page checks `/api/admin/data` before showing upload controls. The public gallery remains `/gallery.html`.
