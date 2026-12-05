# Guest photo sharing update
1. Back up D1. In the existing production D1 console run migrations/0003_guest_photos.sql exactly once (both ALTER statements). Existing photos remain approved. Do not reset the database.
2. Keep the existing private R2 binding GALLERY_BUCKET and DB binding. Disable public bucket access. Keep existing host secrets and RSVP_GUEST_PASSCODE (used for guest uploads).
3. Upload the changed files to the same GitHub paths and deploy Cloudflare Pages. Do not deploy before the migration.
4. Test with a guest passcode: upload a JPEG, verify it is absent from public gallery and direct image URL returns 404 when logged out. Sign into Host Portal, open Gallery Manager, approve, feature, and reject again. Verify public visibility and homepage selection. Test incorrect code, oversized file, and fourth featured photo.
Limits: 20 photos per form, 8 MB each, 60 upload attempts per IP per hour. HEIC requires JPEG conversion. Host uploads remain approved automatically. Existing photos and RSVP records are preserved. No live Cloudflare deployment or browser testing was performed.
