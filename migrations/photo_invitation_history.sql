CREATE TABLE IF NOT EXISTS photo_invitation_history (id TEXT PRIMARY KEY,email TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('sending','accepted','failed')),email_id TEXT,created_at TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS photo_invitation_active ON photo_invitation_history(email) WHERE status='sending';
