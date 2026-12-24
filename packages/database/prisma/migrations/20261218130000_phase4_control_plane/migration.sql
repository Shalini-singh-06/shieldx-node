-- Phase 4: control-plane data model, requested relational tables, RBAC catalog,
-- tenant isolation policies and PostgreSQL RLS.

-- CreateEnum
CREATE TYPE "WebsiteStatus" AS ENUM ('PROTECTED', 'MONITORING', 'PAUSED');

-- CreateEnum
CREATE TYPE "ProtectionMode" AS ENUM ('BLOCK', 'MONITOR');

-- CreateEnum
CREATE TYPE "DomainVerificationStatus" AS ENUM ('PENDING', 'VERIFIED', 'FAILED');

-- CreateEnum
CREATE TYPE "SslStatus" AS ENUM ('PENDING', 'ACTIVE', 'EXPIRED');

-- CreateEnum
CREATE TYPE "IncidentStatus" AS ENUM ('OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED');

-- CreateEnum
CREATE TYPE "WafRuleAction" AS ENUM ('BLOCK', 'CHALLENGE', 'LOG');

-- CreateEnum
CREATE TYPE "IpActionType" AS ENUM ('ALLOW', 'MONITOR', 'BLOCK');

-- CreateEnum
CREATE TYPE "BotAction" AS ENUM ('ALLOW', 'CHALLENGE', 'BLOCK');

-- CreateEnum
CREATE TYPE "ReportFormat" AS ENUM ('PDF', 'CSV', 'JSON');

-- CreateEnum
CREATE TYPE "ReportStatus" AS ENUM ('READY', 'GENERATING', 'SCHEDULED');

-- CreateEnum
CREATE TYPE "IntegrationStatus" AS ENUM ('HEALTHY', 'ATTENTION', 'NOT_CONNECTED');

-- CreateEnum
CREATE TYPE "InvoiceStatus" AS ENUM ('PAID', 'DUE', 'VOID');

-- CreateEnum
CREATE TYPE "SubscriptionStatus" AS ENUM ('TRIALING', 'ACTIVE', 'PAST_DUE', 'CANCELED');

-- Rename Phase 3 tables to the Phase 4 naming convention.
ALTER TABLE "User" RENAME TO "users";
ALTER TABLE "Organization" RENAME TO "organizations";
ALTER TABLE "Membership" RENAME TO "organization_members";
ALTER TABLE "Invitation" RENAME TO "invitations";
ALTER TABLE "Session" RENAME TO "sessions";
ALTER TABLE "MfaChallenge" RENAME TO "mfa_challenges";
ALTER TABLE "RecoveryCode" RENAME TO "recovery_codes";
ALTER TABLE "AuthToken" RENAME TO "auth_tokens";
ALTER TABLE "LoginAudit" RENAME TO "login_audits";
ALTER TABLE "SecurityEvent" RENAME TO "security_events";
ALTER TABLE "AuditLog" RENAME TO "audit_logs";
ALTER TABLE "Policy" RENAME TO "security_policies";
ALTER TABLE "PolicyVersion" RENAME TO "policy_versions";

ALTER INDEX "AuditLog_organizationId_createdAt_idx" RENAME TO "audit_logs_organizationId_createdAt_idx";
ALTER INDEX "AuditLog_organizationId_resourceType_resourceId_idx" RENAME TO "audit_logs_organizationId_resourceType_resourceId_idx";
ALTER INDEX "AuthToken_expiresAt_idx" RENAME TO "auth_tokens_expiresAt_idx";
ALTER INDEX "AuthToken_tokenHash_key" RENAME TO "auth_tokens_tokenHash_key";
ALTER INDEX "AuthToken_userId_purpose_idx" RENAME TO "auth_tokens_userId_purpose_idx";
ALTER INDEX "Invitation_expiresAt_idx" RENAME TO "invitations_expiresAt_idx";
ALTER INDEX "Invitation_organizationId_email_status_idx" RENAME TO "invitations_organizationId_email_status_idx";
ALTER INDEX "Invitation_organizationId_status_idx" RENAME TO "invitations_organizationId_status_idx";
ALTER INDEX "Invitation_tokenHash_key" RENAME TO "invitations_tokenHash_key";
ALTER INDEX "LoginAudit_email_createdAt_idx" RENAME TO "login_audits_email_createdAt_idx";
ALTER INDEX "LoginAudit_ipAddress_createdAt_idx" RENAME TO "login_audits_ipAddress_createdAt_idx";
ALTER INDEX "LoginAudit_userId_createdAt_idx" RENAME TO "login_audits_userId_createdAt_idx";
ALTER INDEX "Membership_organizationId_role_idx" RENAME TO "organization_members_organizationId_role_idx";
ALTER INDEX "Membership_organizationId_userId_key" RENAME TO "organization_members_organizationId_userId_key";
ALTER INDEX "Membership_userId_status_idx" RENAME TO "organization_members_userId_status_idx";
ALTER INDEX "MfaChallenge_tokenHash_key" RENAME TO "mfa_challenges_tokenHash_key";
ALTER INDEX "MfaChallenge_userId_expiresAt_idx" RENAME TO "mfa_challenges_userId_expiresAt_idx";
ALTER INDEX "Organization_createdAt_idx" RENAME TO "organizations_createdAt_idx";
ALTER INDEX "Organization_slug_key" RENAME TO "organizations_slug_key";
ALTER INDEX "Policy_organizationId_name_key" RENAME TO "security_policies_organizationId_name_key";
ALTER INDEX "Policy_organizationId_updatedAt_idx" RENAME TO "security_policies_organizationId_updatedAt_idx";
ALTER INDEX "PolicyVersion_organizationId_createdAt_idx" RENAME TO "policy_versions_organizationId_createdAt_idx";
ALTER INDEX "PolicyVersion_policyId_createdAt_idx" RENAME TO "policy_versions_policyId_createdAt_idx";
ALTER INDEX "PolicyVersion_policyId_version_key" RENAME TO "policy_versions_policyId_version_key";
ALTER INDEX "RecoveryCode_codeHash_key" RENAME TO "recovery_codes_codeHash_key";
ALTER INDEX "RecoveryCode_userId_usedAt_idx" RENAME TO "recovery_codes_userId_usedAt_idx";
ALTER INDEX "SecurityEvent_organizationId_action_idx" RENAME TO "security_events_organizationId_action_idx";
ALTER INDEX "SecurityEvent_organizationId_occurredAt_idx" RENAME TO "security_events_organizationId_occurredAt_idx";
ALTER INDEX "SecurityEvent_organizationId_ruleId_idx" RENAME TO "security_events_organizationId_ruleId_idx";
ALTER INDEX "SecurityEvent_organizationId_severity_idx" RENAME TO "security_events_organizationId_severity_idx";
ALTER INDEX "Session_activeOrganizationId_idx" RENAME TO "sessions_activeOrganizationId_idx";
ALTER INDEX "Session_expiresAt_idx" RENAME TO "sessions_expiresAt_idx";
ALTER INDEX "Session_tokenHash_key" RENAME TO "sessions_tokenHash_key";
ALTER INDEX "Session_userId_revokedAt_idx" RENAME TO "sessions_userId_revokedAt_idx";
ALTER INDEX "User_createdAt_idx" RENAME TO "users_createdAt_idx";
ALTER INDEX "User_emailVerifiedAt_idx" RENAME TO "users_emailVerifiedAt_idx";
ALTER INDEX "User_email_key" RENAME TO "users_email_key";

ALTER TABLE "audit_logs" RENAME CONSTRAINT "AuditLog_actorId_fkey" TO "audit_logs_actorId_fkey";
ALTER TABLE "audit_logs" RENAME CONSTRAINT "AuditLog_organizationId_fkey" TO "audit_logs_organizationId_fkey";
ALTER TABLE "audit_logs" RENAME CONSTRAINT "AuditLog_pkey" TO "audit_logs_pkey";
ALTER TABLE "auth_tokens" RENAME CONSTRAINT "AuthToken_pkey" TO "auth_tokens_pkey";
ALTER TABLE "auth_tokens" RENAME CONSTRAINT "AuthToken_userId_fkey" TO "auth_tokens_userId_fkey";
ALTER TABLE "invitations" RENAME CONSTRAINT "Invitation_invitedById_fkey" TO "invitations_invitedById_fkey";
ALTER TABLE "invitations" RENAME CONSTRAINT "Invitation_organizationId_fkey" TO "invitations_organizationId_fkey";
ALTER TABLE "invitations" RENAME CONSTRAINT "Invitation_pkey" TO "invitations_pkey";
ALTER TABLE "login_audits" RENAME CONSTRAINT "LoginAudit_pkey" TO "login_audits_pkey";
ALTER TABLE "login_audits" RENAME CONSTRAINT "LoginAudit_userId_fkey" TO "login_audits_userId_fkey";
ALTER TABLE "organization_members" RENAME CONSTRAINT "Membership_organizationId_fkey" TO "organization_members_organizationId_fkey";
ALTER TABLE "organization_members" RENAME CONSTRAINT "Membership_pkey" TO "organization_members_pkey";
ALTER TABLE "organization_members" RENAME CONSTRAINT "Membership_userId_fkey" TO "organization_members_userId_fkey";
ALTER TABLE "mfa_challenges" RENAME CONSTRAINT "MfaChallenge_pkey" TO "mfa_challenges_pkey";
ALTER TABLE "mfa_challenges" RENAME CONSTRAINT "MfaChallenge_userId_fkey" TO "mfa_challenges_userId_fkey";
ALTER TABLE "organizations" RENAME CONSTRAINT "Organization_pkey" TO "organizations_pkey";
ALTER TABLE "security_policies" RENAME CONSTRAINT "Policy_organizationId_fkey" TO "security_policies_organizationId_fkey";
ALTER TABLE "security_policies" RENAME CONSTRAINT "Policy_pkey" TO "security_policies_pkey";
ALTER TABLE "policy_versions" RENAME CONSTRAINT "PolicyVersion_organizationId_fkey" TO "policy_versions_organizationId_fkey";
ALTER TABLE "policy_versions" RENAME CONSTRAINT "PolicyVersion_pkey" TO "policy_versions_pkey";
ALTER TABLE "policy_versions" RENAME CONSTRAINT "PolicyVersion_policyId_fkey" TO "policy_versions_policyId_fkey";
ALTER TABLE "recovery_codes" RENAME CONSTRAINT "RecoveryCode_pkey" TO "recovery_codes_pkey";
ALTER TABLE "recovery_codes" RENAME CONSTRAINT "RecoveryCode_userId_fkey" TO "recovery_codes_userId_fkey";
ALTER TABLE "security_events" RENAME CONSTRAINT "SecurityEvent_organizationId_fkey" TO "security_events_organizationId_fkey";
ALTER TABLE "security_events" RENAME CONSTRAINT "SecurityEvent_pkey" TO "security_events_pkey";
ALTER TABLE "sessions" RENAME CONSTRAINT "Session_pkey" TO "sessions_pkey";
ALTER TABLE "sessions" RENAME CONSTRAINT "Session_userId_fkey" TO "sessions_userId_fkey";
ALTER TABLE "users" RENAME CONSTRAINT "User_pkey" TO "users_pkey";

-- Extend existing tables.
-- Phase 4: extend organization settings and existing domain tables.
ALTER TABLE "organizations"
  ADD COLUMN "industry" VARCHAR(120) NOT NULL DEFAULT '',
  ADD COLUMN "website" VARCHAR(320) NOT NULL DEFAULT '',
  ADD COLUMN "supportEmail" VARCHAR(320) NOT NULL DEFAULT '',
  ADD COLUMN "region" VARCHAR(64) NOT NULL DEFAULT 'US East',
  ADD COLUMN "timezone" VARCHAR(64) NOT NULL DEFAULT 'UTC',
  ADD COLUMN "plan" VARCHAR(64) NOT NULL DEFAULT 'Trial',
  ADD COLUMN "seats" INTEGER NOT NULL DEFAULT 5,
  ADD COLUMN "mfaRequired" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "ssoEnabled" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "sessionTimeoutMinutes" INTEGER NOT NULL DEFAULT 60,
  ADD COLUMN "dataRetentionDays" INTEGER NOT NULL DEFAULT 90,
  ADD COLUMN "marketingOptIn" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "securityAlerts" BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN "productUpdates" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "weeklyDigest" BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE "organization_members" ADD COLUMN "roleId" UUID;

ALTER TABLE "security_events"
  ADD COLUMN "websiteId" UUID,
  ADD COLUMN "country" VARCHAR(64) NOT NULL DEFAULT 'Unknown',
  ADD COLUMN "category" VARCHAR(120) NOT NULL DEFAULT 'Uncategorized',
  ADD COLUMN "userAgent" VARCHAR(512) NOT NULL DEFAULT '',
  ADD COLUMN "simulated" BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE "security_policies"
  ADD COLUMN "websiteId" UUID,
  ADD COLUMN "description" VARCHAR(500) NOT NULL DEFAULT '',
  ADD COLUMN "mode" "PolicyMode" NOT NULL DEFAULT 'MONITOR',
  ADD COLUMN "enabled" BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN "createdById" UUID;

-- New Phase 4 tables, indexes and foreign keys.
-- CreateTable
CREATE TABLE "roles" (
    "id" UUID NOT NULL,
    "organizationId" UUID,
    "key" VARCHAR(64) NOT NULL,
    "name" VARCHAR(120) NOT NULL,
    "description" VARCHAR(500) NOT NULL DEFAULT '',
    "isSystem" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "roles_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "permissions" (
    "id" UUID NOT NULL,
    "key" VARCHAR(80) NOT NULL,
    "name" VARCHAR(160) NOT NULL,
    "description" VARCHAR(500) NOT NULL DEFAULT '',
    "category" VARCHAR(64) NOT NULL DEFAULT 'general',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "permissions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "role_permissions" (
    "roleId" UUID NOT NULL,
    "permissionId" UUID NOT NULL,

    CONSTRAINT "role_permissions_pkey" PRIMARY KEY ("roleId","permissionId")
);

-- CreateTable
CREATE TABLE "websites" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "name" VARCHAR(160) NOT NULL,
    "domain" VARCHAR(320) NOT NULL,
    "status" "WebsiteStatus" NOT NULL DEFAULT 'MONITORING',
    "protectionMode" "ProtectionMode" NOT NULL DEFAULT 'MONITOR',
    "region" VARCHAR(64) NOT NULL DEFAULT 'US East',
    "createdById" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "websites_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "domain_verifications" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "websiteId" UUID NOT NULL,
    "domain" VARCHAR(320) NOT NULL,
    "method" VARCHAR(16) NOT NULL DEFAULT 'TXT',
    "token" VARCHAR(128) NOT NULL,
    "status" "DomainVerificationStatus" NOT NULL DEFAULT 'PENDING',
    "verifiedAt" TIMESTAMP(3),
    "lastCheckedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "domain_verifications_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "origin_servers" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "websiteId" UUID NOT NULL,
    "hostname" VARCHAR(255) NOT NULL,
    "port" INTEGER NOT NULL DEFAULT 443,
    "protocol" VARCHAR(16) NOT NULL DEFAULT 'https',
    "health" VARCHAR(32) NOT NULL DEFAULT 'unknown',
    "latencyMs" INTEGER,
    "lastCheckedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "origin_servers_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ssl_certificates" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "websiteId" UUID NOT NULL,
    "issuer" VARCHAR(160) NOT NULL,
    "serialNumber" VARCHAR(160) NOT NULL,
    "issuedAt" TIMESTAMP(3) NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "status" "SslStatus" NOT NULL DEFAULT 'PENDING',
    "autoRenew" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ssl_certificates_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "waf_rules" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "websiteId" UUID,
    "name" VARCHAR(160) NOT NULL,
    "description" VARCHAR(500) NOT NULL DEFAULT '',
    "category" VARCHAR(64) NOT NULL DEFAULT 'custom',
    "pattern" TEXT NOT NULL,
    "action" "WafRuleAction" NOT NULL DEFAULT 'BLOCK',
    "priority" INTEGER NOT NULL DEFAULT 100,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "createdById" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "waf_rules_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "policy_rules" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "policyId" UUID NOT NULL,
    "wafRuleId" UUID,
    "name" VARCHAR(160) NOT NULL,
    "expression" TEXT NOT NULL,
    "action" "WafRuleAction" NOT NULL DEFAULT 'BLOCK',
    "priority" INTEGER NOT NULL DEFAULT 100,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "policy_rules_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ip_lists" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "value" VARCHAR(64) NOT NULL,
    "type" "IpActionType" NOT NULL DEFAULT 'BLOCK',
    "reason" VARCHAR(500) NOT NULL DEFAULT '',
    "expiresAt" TIMESTAMP(3),
    "createdById" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ip_lists_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "rate_limit_rules" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "websiteId" UUID,
    "name" VARCHAR(160) NOT NULL,
    "pathPattern" VARCHAR(500) NOT NULL DEFAULT '*',
    "threshold" INTEGER NOT NULL DEFAULT 100,
    "windowSeconds" INTEGER NOT NULL DEFAULT 60,
    "action" "WafRuleAction" NOT NULL DEFAULT 'CHALLENGE',
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "rate_limit_rules_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "security_incidents" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "websiteId" UUID,
    "title" VARCHAR(240) NOT NULL,
    "description" TEXT NOT NULL DEFAULT '',
    "severity" "EventSeverity" NOT NULL DEFAULT 'MEDIUM',
    "status" "IncidentStatus" NOT NULL DEFAULT 'OPEN',
    "assignedToId" UUID,
    "detectedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "containedAt" TIMESTAMP(3),
    "resolvedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "security_incidents_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "incident_events" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "incidentId" UUID NOT NULL,
    "type" VARCHAR(64) NOT NULL,
    "message" TEXT NOT NULL,
    "actorId" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "incident_events_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "notifications" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "userId" UUID,
    "type" VARCHAR(64) NOT NULL DEFAULT 'system',
    "title" VARCHAR(240) NOT NULL,
    "body" TEXT NOT NULL DEFAULT '',
    "readAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "notifications_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "subscriptions" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "plan" VARCHAR(64) NOT NULL DEFAULT 'Trial',
    "status" "SubscriptionStatus" NOT NULL DEFAULT 'TRIALING',
    "seats" INTEGER NOT NULL DEFAULT 5,
    "pricePerSeatCents" INTEGER NOT NULL DEFAULT 0,
    "currency" VARCHAR(8) NOT NULL DEFAULT 'USD',
    "currentPeriodStart" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "currentPeriodEnd" TIMESTAMP(3) NOT NULL,
    "cancelAtPeriodEnd" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "subscriptions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "usage_records" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "metric" VARCHAR(64) NOT NULL,
    "quantity" INTEGER NOT NULL DEFAULT 0,
    "periodStart" TIMESTAMP(3) NOT NULL,
    "periodEnd" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "usage_records_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "invoices" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "number" VARCHAR(64) NOT NULL,
    "amountCents" INTEGER NOT NULL DEFAULT 0,
    "currency" VARCHAR(8) NOT NULL DEFAULT 'USD',
    "status" "InvoiceStatus" NOT NULL DEFAULT 'DUE',
    "issuedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "dueAt" TIMESTAMP(3),
    "paidAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "invoices_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "api_keys" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "name" VARCHAR(160) NOT NULL,
    "prefix" VARCHAR(32) NOT NULL,
    "keyHash" VARCHAR(128) NOT NULL,
    "scopes" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "lastUsedAt" TIMESTAMP(3),
    "expiresAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "createdById" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "api_keys_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "integrations" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "provider" VARCHAR(64) NOT NULL,
    "name" VARCHAR(160) NOT NULL,
    "status" "IntegrationStatus" NOT NULL DEFAULT 'NOT_CONNECTED',
    "config" JSONB NOT NULL DEFAULT '{}',
    "lastSyncAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "integrations_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "reports" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "name" VARCHAR(160) NOT NULL,
    "format" "ReportFormat" NOT NULL DEFAULT 'PDF',
    "status" "ReportStatus" NOT NULL DEFAULT 'GENERATING',
    "rangeStart" TIMESTAMP(3) NOT NULL,
    "rangeEnd" TIMESTAMP(3) NOT NULL,
    "createdById" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "reports_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "bot_policies" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "name" VARCHAR(160) NOT NULL,
    "action" "BotAction" NOT NULL DEFAULT 'CHALLENGE',
    "userAgentPattern" VARCHAR(500) NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "bot_policies_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "bot_sources" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "name" VARCHAR(160) NOT NULL,
    "category" VARCHAR(64) NOT NULL DEFAULT 'unverified',
    "verified" BOOLEAN NOT NULL DEFAULT false,
    "lastSeenAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "bot_sources_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "api_endpoints" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "websiteId" UUID,
    "method" VARCHAR(16) NOT NULL,
    "path" VARCHAR(500) NOT NULL,
    "authRequired" BOOLEAN NOT NULL DEFAULT true,
    "rateLimited" BOOLEAN NOT NULL DEFAULT false,
    "lastSeenAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "api_endpoints_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "organization_members_roleId_idx" ON "organization_members"("roleId");

-- CreateIndex
CREATE INDEX "roles_isSystem_idx" ON "roles"("isSystem");

-- CreateIndex
CREATE UNIQUE INDEX "roles_organizationId_key_key" ON "roles"("organizationId", "key");

-- CreateIndex
CREATE UNIQUE INDEX "permissions_key_key" ON "permissions"("key");

-- CreateIndex
CREATE INDEX "websites_organizationId_status_idx" ON "websites"("organizationId", "status");

-- CreateIndex
CREATE INDEX "websites_organizationId_createdAt_idx" ON "websites"("organizationId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "websites_organizationId_domain_key" ON "websites"("organizationId", "domain");

-- CreateIndex
CREATE INDEX "domain_verifications_organizationId_status_idx" ON "domain_verifications"("organizationId", "status");

-- CreateIndex
CREATE UNIQUE INDEX "domain_verifications_websiteId_domain_key" ON "domain_verifications"("websiteId", "domain");

-- CreateIndex
CREATE INDEX "origin_servers_organizationId_health_idx" ON "origin_servers"("organizationId", "health");

-- CreateIndex
CREATE UNIQUE INDEX "origin_servers_websiteId_hostname_port_key" ON "origin_servers"("websiteId", "hostname", "port");

-- CreateIndex
CREATE INDEX "ssl_certificates_organizationId_expiresAt_idx" ON "ssl_certificates"("organizationId", "expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "ssl_certificates_websiteId_serialNumber_key" ON "ssl_certificates"("websiteId", "serialNumber");

-- CreateIndex
CREATE INDEX "waf_rules_organizationId_enabled_idx" ON "waf_rules"("organizationId", "enabled");

-- CreateIndex
CREATE INDEX "waf_rules_organizationId_websiteId_idx" ON "waf_rules"("organizationId", "websiteId");

-- CreateIndex
CREATE INDEX "waf_rules_organizationId_category_idx" ON "waf_rules"("organizationId", "category");

-- CreateIndex
CREATE INDEX "policy_rules_organizationId_policyId_idx" ON "policy_rules"("organizationId", "policyId");

-- CreateIndex
CREATE INDEX "policy_rules_policyId_priority_idx" ON "policy_rules"("policyId", "priority");

-- CreateIndex
CREATE INDEX "ip_lists_organizationId_expiresAt_idx" ON "ip_lists"("organizationId", "expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "ip_lists_organizationId_type_value_key" ON "ip_lists"("organizationId", "type", "value");

-- CreateIndex
CREATE INDEX "rate_limit_rules_organizationId_enabled_idx" ON "rate_limit_rules"("organizationId", "enabled");

-- CreateIndex
CREATE INDEX "security_incidents_organizationId_status_idx" ON "security_incidents"("organizationId", "status");

-- CreateIndex
CREATE INDEX "security_incidents_organizationId_severity_idx" ON "security_incidents"("organizationId", "severity");

-- CreateIndex
CREATE INDEX "security_incidents_organizationId_detectedAt_idx" ON "security_incidents"("organizationId", "detectedAt");

-- CreateIndex
CREATE INDEX "incident_events_organizationId_createdAt_idx" ON "incident_events"("organizationId", "createdAt");

-- CreateIndex
CREATE INDEX "incident_events_incidentId_createdAt_idx" ON "incident_events"("incidentId", "createdAt");

-- CreateIndex
CREATE INDEX "notifications_organizationId_createdAt_idx" ON "notifications"("organizationId", "createdAt");

-- CreateIndex
CREATE INDEX "notifications_organizationId_userId_readAt_idx" ON "notifications"("organizationId", "userId", "readAt");

-- CreateIndex
CREATE UNIQUE INDEX "subscriptions_organizationId_key" ON "subscriptions"("organizationId");

-- CreateIndex
CREATE INDEX "usage_records_organizationId_periodStart_idx" ON "usage_records"("organizationId", "periodStart");

-- CreateIndex
CREATE UNIQUE INDEX "usage_records_organizationId_metric_periodStart_key" ON "usage_records"("organizationId", "metric", "periodStart");

-- CreateIndex
CREATE INDEX "invoices_organizationId_status_idx" ON "invoices"("organizationId", "status");

-- CreateIndex
CREATE UNIQUE INDEX "invoices_organizationId_number_key" ON "invoices"("organizationId", "number");

-- CreateIndex
CREATE UNIQUE INDEX "api_keys_prefix_key" ON "api_keys"("prefix");

-- CreateIndex
CREATE INDEX "api_keys_organizationId_revokedAt_idx" ON "api_keys"("organizationId", "revokedAt");

-- CreateIndex
CREATE UNIQUE INDEX "integrations_organizationId_provider_key" ON "integrations"("organizationId", "provider");

-- CreateIndex
CREATE INDEX "reports_organizationId_createdAt_idx" ON "reports"("organizationId", "createdAt");

-- CreateIndex
CREATE INDEX "bot_policies_organizationId_enabled_idx" ON "bot_policies"("organizationId", "enabled");

-- CreateIndex
CREATE INDEX "bot_sources_organizationId_category_idx" ON "bot_sources"("organizationId", "category");

-- CreateIndex
CREATE INDEX "api_endpoints_organizationId_path_idx" ON "api_endpoints"("organizationId", "path");

-- CreateIndex
CREATE INDEX "security_events_organizationId_websiteId_occurredAt_idx" ON "security_events"("organizationId", "websiteId", "occurredAt");

-- CreateIndex
CREATE INDEX "security_events_organizationId_category_idx" ON "security_events"("organizationId", "category");

-- AddForeignKey
ALTER TABLE "organization_members" ADD CONSTRAINT "organization_members_roleId_fkey" FOREIGN KEY ("roleId") REFERENCES "roles"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "roles" ADD CONSTRAINT "roles_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "role_permissions" ADD CONSTRAINT "role_permissions_roleId_fkey" FOREIGN KEY ("roleId") REFERENCES "roles"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "role_permissions" ADD CONSTRAINT "role_permissions_permissionId_fkey" FOREIGN KEY ("permissionId") REFERENCES "permissions"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "websites" ADD CONSTRAINT "websites_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "domain_verifications" ADD CONSTRAINT "domain_verifications_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "domain_verifications" ADD CONSTRAINT "domain_verifications_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "origin_servers" ADD CONSTRAINT "origin_servers_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "origin_servers" ADD CONSTRAINT "origin_servers_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ssl_certificates" ADD CONSTRAINT "ssl_certificates_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ssl_certificates" ADD CONSTRAINT "ssl_certificates_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "security_policies" ADD CONSTRAINT "security_policies_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "waf_rules" ADD CONSTRAINT "waf_rules_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "waf_rules" ADD CONSTRAINT "waf_rules_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "policy_rules" ADD CONSTRAINT "policy_rules_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "policy_rules" ADD CONSTRAINT "policy_rules_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "security_policies"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "policy_rules" ADD CONSTRAINT "policy_rules_wafRuleId_fkey" FOREIGN KEY ("wafRuleId") REFERENCES "waf_rules"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ip_lists" ADD CONSTRAINT "ip_lists_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "rate_limit_rules" ADD CONSTRAINT "rate_limit_rules_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "rate_limit_rules" ADD CONSTRAINT "rate_limit_rules_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "security_incidents" ADD CONSTRAINT "security_incidents_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "security_incidents" ADD CONSTRAINT "security_incidents_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "security_incidents" ADD CONSTRAINT "security_incidents_assignedToId_fkey" FOREIGN KEY ("assignedToId") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "incident_events" ADD CONSTRAINT "incident_events_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "incident_events" ADD CONSTRAINT "incident_events_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "incident_events" ADD CONSTRAINT "incident_events_actorId_fkey" FOREIGN KEY ("actorId") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "notifications" ADD CONSTRAINT "notifications_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "notifications" ADD CONSTRAINT "notifications_userId_fkey" FOREIGN KEY ("userId") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "subscriptions" ADD CONSTRAINT "subscriptions_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "usage_records" ADD CONSTRAINT "usage_records_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "invoices" ADD CONSTRAINT "invoices_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "api_keys" ADD CONSTRAINT "api_keys_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "integrations" ADD CONSTRAINT "integrations_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "reports" ADD CONSTRAINT "reports_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "bot_policies" ADD CONSTRAINT "bot_policies_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "bot_sources" ADD CONSTRAINT "bot_sources_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "api_endpoints" ADD CONSTRAINT "api_endpoints_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "api_endpoints" ADD CONSTRAINT "api_endpoints_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "security_events" ADD CONSTRAINT "security_events_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- ===========================================================================
-- Phase 4: RBAC catalog seed (system roles and permissions)
-- ===========================================================================

INSERT INTO "roles" ("id", "organizationId", "key", "name", "description", "isSystem", "updatedAt")
SELECT gen_random_uuid(), NULL, v.key, v.name, v.description, true, CURRENT_TIMESTAMP
FROM (VALUES
  ('OWNER', 'Owner', 'Full control of the organization'),
  ('ADMIN', 'Administrator', 'Manage members, security configuration and billing visibility'),
  ('SECURITY_ANALYST', 'Security Analyst', 'Investigate incidents and tune protection'),
  ('SECURITY_OPERATOR', 'Security Operator', 'Operate websites and respond to incidents'),
  ('READ_ONLY_VIEWER', 'Read-only Viewer', 'Read security data without changing configuration'),
  ('BILLING_MANAGER', 'Billing Manager', 'Manage subscription and invoices')
) AS v(key, name, description)
WHERE NOT EXISTS (
  SELECT 1 FROM "roles" r WHERE r."organizationId" IS NULL AND r."key" = v.key
);

INSERT INTO "permissions" ("id", "key", "name", "category")
SELECT gen_random_uuid(), v.key, v.name, v.category
FROM (VALUES
  ('organization:read', 'Read organization', 'organization'),
  ('organization:update', 'Update organization', 'organization'),
  ('organization:delete', 'Delete organization', 'organization'),
  ('member:read', 'Read members', 'members'),
  ('member:invite', 'Invite members', 'members'),
  ('member:update_role', 'Update member roles', 'members'),
  ('member:remove', 'Remove members', 'members'),
  ('invitation:read', 'Read invitations', 'members'),
  ('invitation:revoke', 'Revoke invitations', 'members'),
  ('role:read', 'Read roles', 'roles'),
  ('role:write', 'Manage roles', 'roles'),
  ('user:read', 'Read users', 'users'),
  ('audit:read', 'Read audit logs', 'audit'),
  ('security_event:read', 'Read security events', 'events'),
  ('analytics:read', 'Read analytics', 'analytics'),
  ('website:read', 'Read websites', 'websites'),
  ('website:write', 'Manage websites', 'websites'),
  ('domain:read', 'Read domain verifications', 'domains'),
  ('domain:write', 'Manage domain verifications', 'domains'),
  ('origin:read', 'Read origin servers', 'origins'),
  ('origin:write', 'Manage origin servers', 'origins'),
  ('policy:read', 'Read security policies', 'policies'),
  ('policy:write', 'Manage security policies', 'policies'),
  ('waf_rule:read', 'Read WAF rules', 'waf'),
  ('waf_rule:write', 'Manage WAF rules', 'waf'),
  ('ip_list:read', 'Read IP lists', 'ip'),
  ('ip_list:write', 'Manage IP lists', 'ip'),
  ('rate_limit:read', 'Read rate limits', 'rate-limits'),
  ('rate_limit:write', 'Manage rate limits', 'rate-limits'),
  ('incident:read', 'Read incidents', 'incidents'),
  ('incident:write', 'Manage incidents', 'incidents'),
  ('notification:read', 'Read notifications', 'notifications'),
  ('notification:write', 'Manage notifications', 'notifications'),
  ('integration:read', 'Read integrations', 'integrations'),
  ('integration:write', 'Manage integrations', 'integrations'),
  ('billing:read', 'Read billing', 'billing'),
  ('billing:write', 'Manage billing', 'billing'),
  ('api_key:read', 'Read API keys', 'api-keys'),
  ('api_key:write', 'Manage API keys', 'api-keys'),
  ('session:revoke', 'Revoke sessions', 'sessions')
) AS v(key, name, category)
WHERE NOT EXISTS (
  SELECT 1 FROM "permissions" p WHERE p."key" = v.key
);

INSERT INTO "role_permissions" ("roleId", "permissionId")
SELECT r."id", p."id"
FROM (VALUES
  ('OWNER', 'organization:read'), ('OWNER', 'organization:update'), ('OWNER', 'organization:delete'),
  ('OWNER', 'member:read'), ('OWNER', 'member:invite'), ('OWNER', 'member:update_role'), ('OWNER', 'member:remove'),
  ('OWNER', 'invitation:read'), ('OWNER', 'invitation:revoke'), ('OWNER', 'role:read'), ('OWNER', 'role:write'),
  ('OWNER', 'user:read'), ('OWNER', 'audit:read'), ('OWNER', 'security_event:read'), ('OWNER', 'analytics:read'),
  ('OWNER', 'website:read'), ('OWNER', 'website:write'), ('OWNER', 'domain:read'), ('OWNER', 'domain:write'),
  ('OWNER', 'origin:read'), ('OWNER', 'origin:write'), ('OWNER', 'policy:read'), ('OWNER', 'policy:write'),
  ('OWNER', 'waf_rule:read'), ('OWNER', 'waf_rule:write'), ('OWNER', 'ip_list:read'), ('OWNER', 'ip_list:write'),
  ('OWNER', 'rate_limit:read'), ('OWNER', 'rate_limit:write'), ('OWNER', 'incident:read'), ('OWNER', 'incident:write'),
  ('OWNER', 'notification:read'), ('OWNER', 'notification:write'), ('OWNER', 'integration:read'), ('OWNER', 'integration:write'),
  ('OWNER', 'billing:read'), ('OWNER', 'billing:write'), ('OWNER', 'api_key:read'), ('OWNER', 'api_key:write'),
  ('OWNER', 'session:revoke'),
  ('ADMIN', 'organization:read'), ('ADMIN', 'organization:update'),
  ('ADMIN', 'member:read'), ('ADMIN', 'member:invite'), ('ADMIN', 'member:update_role'), ('ADMIN', 'member:remove'),
  ('ADMIN', 'invitation:read'), ('ADMIN', 'invitation:revoke'), ('ADMIN', 'role:read'), ('ADMIN', 'role:write'),
  ('ADMIN', 'user:read'), ('ADMIN', 'audit:read'), ('ADMIN', 'security_event:read'), ('ADMIN', 'analytics:read'),
  ('ADMIN', 'website:read'), ('ADMIN', 'website:write'), ('ADMIN', 'domain:read'), ('ADMIN', 'domain:write'),
  ('ADMIN', 'origin:read'), ('ADMIN', 'origin:write'), ('ADMIN', 'policy:read'), ('ADMIN', 'policy:write'),
  ('ADMIN', 'waf_rule:read'), ('ADMIN', 'waf_rule:write'), ('ADMIN', 'ip_list:read'), ('ADMIN', 'ip_list:write'),
  ('ADMIN', 'rate_limit:read'), ('ADMIN', 'rate_limit:write'), ('ADMIN', 'incident:read'), ('ADMIN', 'incident:write'),
  ('ADMIN', 'notification:read'), ('ADMIN', 'notification:write'), ('ADMIN', 'integration:read'), ('ADMIN', 'integration:write'),
  ('ADMIN', 'billing:read'), ('ADMIN', 'api_key:read'), ('ADMIN', 'api_key:write'), ('ADMIN', 'session:revoke'),
  ('SECURITY_ANALYST', 'organization:read'), ('SECURITY_ANALYST', 'member:read'), ('SECURITY_ANALYST', 'audit:read'),
  ('SECURITY_ANALYST', 'security_event:read'), ('SECURITY_ANALYST', 'analytics:read'),
  ('SECURITY_ANALYST', 'website:read'), ('SECURITY_ANALYST', 'domain:read'), ('SECURITY_ANALYST', 'origin:read'),
  ('SECURITY_ANALYST', 'policy:read'), ('SECURITY_ANALYST', 'policy:write'),
  ('SECURITY_ANALYST', 'waf_rule:read'), ('SECURITY_ANALYST', 'waf_rule:write'),
  ('SECURITY_ANALYST', 'ip_list:read'), ('SECURITY_ANALYST', 'ip_list:write'),
  ('SECURITY_ANALYST', 'rate_limit:read'), ('SECURITY_ANALYST', 'rate_limit:write'),
  ('SECURITY_ANALYST', 'incident:read'), ('SECURITY_ANALYST', 'incident:write'),
  ('SECURITY_ANALYST', 'notification:read'), ('SECURITY_ANALYST', 'notification:write'),
  ('SECURITY_ANALYST', 'role:read'), ('SECURITY_ANALYST', 'user:read'),
  ('SECURITY_ANALYST', 'api_key:read'), ('SECURITY_ANALYST', 'integration:read'), ('SECURITY_ANALYST', 'billing:read'),
  ('SECURITY_OPERATOR', 'organization:read'), ('SECURITY_OPERATOR', 'member:read'),
  ('SECURITY_OPERATOR', 'security_event:read'), ('SECURITY_OPERATOR', 'analytics:read'),
  ('SECURITY_OPERATOR', 'website:read'), ('SECURITY_OPERATOR', 'website:write'),
  ('SECURITY_OPERATOR', 'domain:read'), ('SECURITY_OPERATOR', 'domain:write'),
  ('SECURITY_OPERATOR', 'origin:read'), ('SECURITY_OPERATOR', 'origin:write'),
  ('SECURITY_OPERATOR', 'policy:read'), ('SECURITY_OPERATOR', 'waf_rule:read'), ('SECURITY_OPERATOR', 'waf_rule:write'),
  ('SECURITY_OPERATOR', 'ip_list:read'), ('SECURITY_OPERATOR', 'ip_list:write'),
  ('SECURITY_OPERATOR', 'rate_limit:read'), ('SECURITY_OPERATOR', 'rate_limit:write'),
  ('SECURITY_OPERATOR', 'incident:read'), ('SECURITY_OPERATOR', 'incident:write'),
  ('SECURITY_OPERATOR', 'notification:read'), ('SECURITY_OPERATOR', 'user:read'),
  ('READ_ONLY_VIEWER', 'organization:read'), ('READ_ONLY_VIEWER', 'audit:read'),
  ('READ_ONLY_VIEWER', 'security_event:read'), ('READ_ONLY_VIEWER', 'analytics:read'),
  ('READ_ONLY_VIEWER', 'website:read'), ('READ_ONLY_VIEWER', 'domain:read'), ('READ_ONLY_VIEWER', 'origin:read'),
  ('READ_ONLY_VIEWER', 'policy:read'), ('READ_ONLY_VIEWER', 'waf_rule:read'),
  ('READ_ONLY_VIEWER', 'ip_list:read'), ('READ_ONLY_VIEWER', 'rate_limit:read'),
  ('READ_ONLY_VIEWER', 'incident:read'), ('READ_ONLY_VIEWER', 'notification:read'),
  ('READ_ONLY_VIEWER', 'integration:read'), ('READ_ONLY_VIEWER', 'role:read'),
  ('BILLING_MANAGER', 'organization:read'), ('BILLING_MANAGER', 'billing:read'),
  ('BILLING_MANAGER', 'billing:write'), ('BILLING_MANAGER', 'user:read')
) AS v(role_key, permission_key)
JOIN "roles" r ON r."organizationId" IS NULL AND r."key" = v.role_key
JOIN "permissions" p ON p."key" = v.permission_key
WHERE NOT EXISTS (
  SELECT 1 FROM "role_permissions" rp WHERE rp."roleId" = r."id" AND rp."permissionId" = p."id"
);

-- Backfill relational role references for memberships that predate Phase 4.
UPDATE "organization_members" m
SET "roleId" = r."id"
FROM "roles" r
WHERE r."organizationId" IS NULL AND r."key" = m."role"::text;

-- ===========================================================================
-- Phase 4: PostgreSQL Row-Level Security (defense in depth)
--
-- Runtime role must be non-superuser and non-BYPASSRLS. Every
-- organization-scoped table is FORCE RLS and reads/writes only the
-- organization carried in app.current_organization.
-- ===========================================================================

DROP POLICY IF EXISTS "membership_tenant_isolation" ON "organization_members";
DROP POLICY IF EXISTS "invitation_tenant_isolation" ON "invitations";
DROP POLICY IF EXISTS "security_event_tenant_isolation" ON "security_events";
DROP POLICY IF EXISTS "audit_log_tenant_isolation" ON "audit_logs";
DROP POLICY IF EXISTS "policy_tenant_isolation" ON "security_policies";
DROP POLICY IF EXISTS "policy_version_tenant_isolation" ON "policy_versions";

ALTER TABLE "organization_members" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "organization_members" FORCE ROW LEVEL SECURITY;
CREATE POLICY "organization_members_tenant_isolation" ON "organization_members"
  USING (
    "organizationId"::text = current_setting('app.current_organization', true)
    OR (
      coalesce(current_setting('app.current_organization', true), '') = ''
      AND "userId"::text = current_setting('app.current_user', true)
    )
  )
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "invitations" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "invitations" FORCE ROW LEVEL SECURITY;
CREATE POLICY "invitations_tenant_isolation" ON "invitations"
  USING (
    "organizationId"::text = current_setting('app.current_organization', true)
    OR "tokenHash" = current_setting('app.current_invitation_token', true)
  )
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "roles" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "roles" FORCE ROW LEVEL SECURITY;
CREATE POLICY "roles_tenant_isolation" ON "roles"
  USING (
    "organizationId" IS NULL
    OR "organizationId"::text = current_setting('app.current_organization', true)
  )
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "security_events" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "security_events" FORCE ROW LEVEL SECURITY;
CREATE POLICY "security_events_tenant_isolation" ON "security_events"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "audit_logs" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "audit_logs" FORCE ROW LEVEL SECURITY;
CREATE POLICY "audit_logs_tenant_isolation" ON "audit_logs"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "security_policies" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "security_policies" FORCE ROW LEVEL SECURITY;
CREATE POLICY "security_policies_tenant_isolation" ON "security_policies"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "policy_versions" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "policy_versions" FORCE ROW LEVEL SECURITY;
CREATE POLICY "policy_versions_tenant_isolation" ON "policy_versions"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "websites" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "websites" FORCE ROW LEVEL SECURITY;
CREATE POLICY "websites_tenant_isolation" ON "websites"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "domain_verifications" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "domain_verifications" FORCE ROW LEVEL SECURITY;
CREATE POLICY "domain_verifications_tenant_isolation" ON "domain_verifications"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "origin_servers" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "origin_servers" FORCE ROW LEVEL SECURITY;
CREATE POLICY "origin_servers_tenant_isolation" ON "origin_servers"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "ssl_certificates" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ssl_certificates" FORCE ROW LEVEL SECURITY;
CREATE POLICY "ssl_certificates_tenant_isolation" ON "ssl_certificates"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "waf_rules" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "waf_rules" FORCE ROW LEVEL SECURITY;
CREATE POLICY "waf_rules_tenant_isolation" ON "waf_rules"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "policy_rules" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "policy_rules" FORCE ROW LEVEL SECURITY;
CREATE POLICY "policy_rules_tenant_isolation" ON "policy_rules"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "ip_lists" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ip_lists" FORCE ROW LEVEL SECURITY;
CREATE POLICY "ip_lists_tenant_isolation" ON "ip_lists"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "rate_limit_rules" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "rate_limit_rules" FORCE ROW LEVEL SECURITY;
CREATE POLICY "rate_limit_rules_tenant_isolation" ON "rate_limit_rules"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "security_incidents" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "security_incidents" FORCE ROW LEVEL SECURITY;
CREATE POLICY "security_incidents_tenant_isolation" ON "security_incidents"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "incident_events" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "incident_events" FORCE ROW LEVEL SECURITY;
CREATE POLICY "incident_events_tenant_isolation" ON "incident_events"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "notifications" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "notifications" FORCE ROW LEVEL SECURITY;
CREATE POLICY "notifications_tenant_isolation" ON "notifications"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "subscriptions" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "subscriptions" FORCE ROW LEVEL SECURITY;
CREATE POLICY "subscriptions_tenant_isolation" ON "subscriptions"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "usage_records" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "usage_records" FORCE ROW LEVEL SECURITY;
CREATE POLICY "usage_records_tenant_isolation" ON "usage_records"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "invoices" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "invoices" FORCE ROW LEVEL SECURITY;
CREATE POLICY "invoices_tenant_isolation" ON "invoices"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "api_keys" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "api_keys" FORCE ROW LEVEL SECURITY;
CREATE POLICY "api_keys_tenant_isolation" ON "api_keys"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "integrations" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "integrations" FORCE ROW LEVEL SECURITY;
CREATE POLICY "integrations_tenant_isolation" ON "integrations"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "reports" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "reports" FORCE ROW LEVEL SECURITY;
CREATE POLICY "reports_tenant_isolation" ON "reports"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "bot_policies" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "bot_policies" FORCE ROW LEVEL SECURITY;
CREATE POLICY "bot_policies_tenant_isolation" ON "bot_policies"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "bot_sources" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "bot_sources" FORCE ROW LEVEL SECURITY;
CREATE POLICY "bot_sources_tenant_isolation" ON "bot_sources"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "api_endpoints" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "api_endpoints" FORCE ROW LEVEL SECURITY;
CREATE POLICY "api_endpoints_tenant_isolation" ON "api_endpoints"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));
