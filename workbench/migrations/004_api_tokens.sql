-- API tokens for agents (MCP). The table exists since 001; these columns are new and older versions ignore them.
ALTER TABLE api_tokens ADD COLUMN token_prefix TEXT;
ALTER TABLE api_tokens ADD COLUMN expires_at TEXT;
CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens (token_hash);
