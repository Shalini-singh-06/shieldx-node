-- Phase 17 follow-up: store the reason a source reported for its action.
-- Reasons are short, source-provided explanations only. Request/response
-- bodies, cookies, credentials and payment data must never be stored here.
ALTER TABLE "activity_logs" ADD COLUMN "actionReason" VARCHAR(500);
