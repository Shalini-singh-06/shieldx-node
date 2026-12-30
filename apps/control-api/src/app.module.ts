import path from 'node:path';
import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { APP_GUARD } from '@nestjs/core';
import { controlApiEnvSchema, parseEnv } from '@shieldx/shared-types';
import { ActivityLogsModule } from './activity-logs/activity-logs.module';
import { AnalyticsModule } from './analytics/analytics.module';
import { AiModule } from './ai/ai.module';
import { ApiSecurityModule } from './api-security/api-security.module';
import { AppController } from './app.controller';
import { AuditModule } from './audit/audit.module';
import { ComplianceModule } from './compliance/compliance.module';
import { AuthModule } from './auth/auth.module';
import { CsrfGuard } from './auth/guards/csrf.guard';
import { GlobalRateLimitGuard } from './common/guards/global-rate-limit.guard';
import { MfaEnforcementGuard } from './auth/guards/mfa-enforcement.guard';
import { SessionAuthGuard } from './auth/guards/session-auth.guard';
import { BillingModule } from './billing/billing.module';
import { DatabaseModule } from './database/database.module';
import { DomainsModule } from './domains/domains.module';
import { EventsModule } from './events/events.module';
import { ExecutiveModule } from './executive/executive.module';
import { GatewayModule } from './gateway/gateway.module';
import { GatewayHealthModule } from './gateway-health/gateway-health.module';
import { HealthModule } from './health/health.module';
import { IncidentsModule } from './incidents/incidents.module';
import { IntelligenceModule } from './intelligence/intelligence.module';
import { IntegrationsModule } from './integrations/integrations.module';
import { LoggingModule } from './logging/logging.module';
import { MembersModule } from './members/members.module';
import { NotificationsModule } from './notifications/notifications.module';
import { OnboardingModule } from './onboarding/onboarding.module';
import { OrganizationsModule } from './organizations/organizations.module';
import { OriginsModule } from './origins/origins.module';
import { PlatformModule } from './platform/platform.module';
import { PoliciesModule } from './policies/policies.module';
import { RolesModule } from './roles/roles.module';
import { SecurityModule } from './security/security.module';
import { SecurityHealthModule } from './security-health/security-health.module';
import { SecurityPerformanceModule } from './security-performance/security-performance.module';
import { SslIntelligenceModule } from './ssl-intelligence/ssl-intelligence.module';
import { UsersModule } from './users/users.module';
import { WafRulesModule } from './waf-rules/waf-rules.module';
import { WebsitesModule } from './websites/websites.module';

const envFilePaths = [path.resolve(__dirname, '../../../.env'), path.resolve(__dirname, '../.env')];

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      cache: true,
      envFilePath: envFilePaths,
      validate: (raw) => parseEnv(controlApiEnvSchema, raw),
    }),
    LoggingModule,
    DatabaseModule,
    AuthModule,
    OrganizationsModule,
    MembersModule,
    UsersModule,
    RolesModule,
    WebsitesModule,
    DomainsModule,
    OriginsModule,
    OnboardingModule,
    GatewayModule,
    GatewayHealthModule,
    PoliciesModule,
    WafRulesModule,
    IntelligenceModule,
    ApiSecurityModule,
    AiModule,
    IncidentsModule,
    EventsModule,
    ActivityLogsModule,
    AnalyticsModule,
    SecurityModule,
    ComplianceModule,
    ExecutiveModule,
    SecurityHealthModule,
    SecurityPerformanceModule,
    SslIntelligenceModule,
    NotificationsModule,
    IntegrationsModule,
    BillingModule,
    AuditModule,
    PlatformModule,
    HealthModule,
  ],
  controllers: [AppController],
  providers: [
    { provide: APP_GUARD, useClass: GlobalRateLimitGuard },
    { provide: APP_GUARD, useClass: SessionAuthGuard },
    { provide: APP_GUARD, useClass: CsrfGuard },
    { provide: APP_GUARD, useClass: MfaEnforcementGuard },
  ],
})
export class AppModule {}
