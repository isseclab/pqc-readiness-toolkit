-- Schedules: how the schedule was entered (preset or cron) and who gets emailed, and when.
ALTER TABLE schedules ADD COLUMN mode TEXT NOT NULL DEFAULT 'cron';
ALTER TABLE schedules ADD COLUMN preset TEXT;
ALTER TABLE schedules ADD COLUMN notify_when TEXT NOT NULL DEFAULT 'never';
ALTER TABLE schedules ADD COLUMN recipients TEXT NOT NULL DEFAULT '[]';
ALTER TABLE schedules ADD COLUMN last_fired_at TEXT;
ALTER TABLE schedules ADD COLUMN created_at TEXT;
ALTER TABLE schedules ADD COLUMN updated_at TEXT;
-- Runs: email delivery outcome.
ALTER TABLE runs ADD COLUMN notified_at TEXT;
ALTER TABLE runs ADD COLUMN notify_status TEXT;
CREATE INDEX IF NOT EXISTS idx_schedules_due ON schedules (enabled, next_run_at);
