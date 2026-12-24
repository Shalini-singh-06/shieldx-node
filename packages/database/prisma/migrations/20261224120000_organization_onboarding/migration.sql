-- Customer onboarding: organization profile fields and onboarding progress.
--
-- Additive only. Existing organizations are marked onboarding-complete so
-- returning customers are never forced through the first-run journey. New
-- organizations are created with an empty progress record by the control API.

ALTER TABLE "organizations" ADD COLUMN "organizationType" VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE "organizations" ADD COLUMN "companySize" VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE "organizations" ADD COLUMN "country" VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE "organizations" ADD COLUMN "description" VARCHAR(1000) NOT NULL DEFAULT '';
ALTER TABLE "organizations" ADD COLUMN "logoDataUrl" TEXT NOT NULL DEFAULT '';
ALTER TABLE "organizations" ADD COLUMN "onboardingStartedAt" TIMESTAMP(3);
ALTER TABLE "organizations" ADD COLUMN "onboardingCompletedAt" TIMESTAMP(3);
ALTER TABLE "organizations" ADD COLUMN "onboardingCompletedSteps" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
ALTER TABLE "organizations" ADD COLUMN "onboardingSkippedSteps" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

-- Existing organizations pre-date the onboarding journey. Mark them complete
-- so their members land directly on the dashboard.
UPDATE "organizations"
SET
  "onboardingStartedAt" = COALESCE("createdAt", NOW()),
  "onboardingCompletedAt" = COALESCE("createdAt", NOW()),
  "onboardingCompletedSteps" = ARRAY['organization', 'profile', 'team', 'preferences']::TEXT[]
WHERE "onboardingCompletedAt" IS NULL;
