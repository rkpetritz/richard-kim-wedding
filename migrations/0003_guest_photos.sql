ALTER TABLE gallery_photos ADD COLUMN status TEXT NOT NULL DEFAULT 'approved' CHECK(status IN ('approved','pending','rejected'));
ALTER TABLE gallery_photos ADD COLUMN submitter TEXT NOT NULL DEFAULT 'Richard & Kim';
