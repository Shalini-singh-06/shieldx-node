import { createHash, randomBytes } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  DomainVerificationStatus,
  OnboardingState,
  OriginAuthType,
  OriginVerificationStatus,
  Prisma,
  ProxyStatus,
  SslStatus,
  WebsiteHealth,
  WebsiteStatus,
  type DomainVerification,
  type OriginServer,
  type SslCertificate,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { SecretBox } from '../common/crypto/secret-box';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import { assertValidId, page, present, presentValue } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type { ConfigureOriginInput, AddDomainInput } from './dto/onboarding.dto';
import { NETWORK_PROBE, type NetworkProbe, type OriginBypassResult } from './network-probe';
import { assertAllowedPort, assertSafeHostname, UnsafeTargetError } from './ssrf';

const ONBOARDING_INCLUDE = {
  domains: { orderBy: [{ isPrimary: 'desc' }, { createdAt: 'asc' }] },
  origins: { orderBy: [{ createdAt: 'asc' }] },
  sslCertificates: { orderBy: [{ issuedAt: 'desc' }] },
} satisfies Prisma.WebsiteInclude;

type OnboardingWebsite = Prisma.WebsiteGetPayload<{ include: typeof ONBOARDING_INCLUDE }>;

export interface OnboardingView {
  websiteId: string;
  name: string;
  domain: string;
  state: OnboardingState;
  status: WebsiteStatus;
  nextStep: string;
  requirements: {
    domainVerified: boolean;
    originVerified: boolean;
    certificateActive: boolean;
    trafficVerified: boolean;
  };
  primaryDomain: DomainVerification | null;
  domains: DomainVerification[];
  origin: Omit<OriginServer, 'encryptedCredentials'> | null;
  certificate: (SslCertificate & { simulated: boolean }) | null;
  dns: ReturnType<OnboardingService['dnsInstructions']> | null;
  health: {
    status: WebsiteHealth;
    message: string | null;
    lastCheckedAt: Date | null;
    lastTrafficAt: Date | null;
  };
  proxy: {
    status: ProxyStatus;
    detail: string | null;
    trafficVerifiedAt: Date | null;
    protectionActivatedAt: Date | null;
  };
  failureReason: string | null;
  simulation: { tls: boolean; note: string };
  [key: string]: unknown;
}

interface OnboardingConfig {
  cnameTarget: string;
  originCredentialKey: string;
  tlsIssuer: string;
  simulatedTls: boolean;
  tlsValidityDays: number;
  tlsRenewalDays: number;
  allowedPorts: number[];
}

@Injectable()
export class OnboardingService extends ScopedService {
  private readonly config: OnboardingConfig;
  private readonly secretBox: SecretBox;

  constructor(
    database: DatabaseService,
    configService: ConfigService,
    @Inject(NETWORK_PROBE) private readonly probe: NetworkProbe,
  ) {
    super(database);
    this.config = {
      cnameTarget: configService.getOrThrow<string>('ONBOARDING_CNAME_TARGET'),
      originCredentialKey: configService.getOrThrow<string>('ONBOARDING_ORIGIN_CREDENTIAL_KEY'),
      tlsIssuer: configService.getOrThrow<string>('ONBOARDING_TLS_ISSUER'),
      simulatedTls: configService.get<boolean>('ONBOARDING_SIMULATED_TLS') ?? true,
      tlsValidityDays: configService.get<number>('ONBOARDING_TLS_VALIDITY_DAYS') ?? 90,
      tlsRenewalDays: configService.get<number>('ONBOARDING_TLS_RENEWAL_DAYS') ?? 60,
      allowedPorts: configService.get<number[]>('ONBOARDING_ALLOWED_PORTS') ?? [
        80, 443, 8080, 8443,
      ],
    };
    this.secretBox = new SecretBox(this.config.originCredentialKey);
  }

  private load(
    access: OrganizationAccess,
    auth: AuthContext,
    websiteId: string,
  ): Promise<OnboardingWebsite> {
    assertValidId(websiteId);
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return presentValue(website, 'Website not found');
    });
  }

  private primaryDomain(website: OnboardingWebsite): DomainVerification | null {
    return website.domains.find((domain) => domain.isPrimary) ?? website.domains[0] ?? null;
  }

  private primaryOrigin(website: OnboardingWebsite): OriginServer | null {
    return website.origins[0] ?? null;
  }

  private activeCertificate(website: OnboardingWebsite): SslCertificate | null {
    return (
      website.sslCertificates.find(
        (certificate) =>
          certificate.status === SslStatus.ACTIVE && certificate.expiresAt > new Date(),
      ) ?? null
    );
  }

  private sanitizeOrigin(origin: OriginServer | null) {
    if (!origin) {
      return null;
    }
    const { encryptedCredentials: _encryptedCredentials, ...safe } = origin;
    return { ...safe, hasCredentials: Boolean(_encryptedCredentials) };
  }

  private requirements(website: OnboardingWebsite) {
    const domain = this.primaryDomain(website);
    const origin = this.primaryOrigin(website);
    const certificate = this.activeCertificate(website);
    return {
      domainVerified: domain?.status === DomainVerificationStatus.VERIFIED,
      originVerified: origin?.verificationStatus === OriginVerificationStatus.verified,
      certificateActive: Boolean(certificate),
      trafficVerified: Boolean(website.trafficVerifiedAt),
    };
  }

  private nextStep(website: OnboardingWebsite): string {
    if (website.onboardingState === OnboardingState.suspended) {
      return 'resume';
    }
    if (website.onboardingState === OnboardingState.protected) {
      return 'complete';
    }
    const requirements = this.requirements(website);
    if (!requirements.domainVerified) {
      return 'verify_domain';
    }
    if (!this.primaryOrigin(website)) {
      return 'configure_origin';
    }
    if (!requirements.originVerified) {
      return 'verify_origin';
    }
    if (!requirements.certificateActive) {
      return 'provision_certificate';
    }
    if (!requirements.trafficVerified) {
      return 'route_traffic';
    }
    return 'activate';
  }

  dnsInstructions(domain: DomainVerification | null) {
    if (!domain) {
      return null;
    }
    const verified = domain.status === DomainVerificationStatus.VERIFIED;
    const verification =
      domain.method === 'CNAME'
        ? {
            method: 'CNAME' as const,
            name: domain.domain,
            fqdn: domain.domain,
            value: domain.cnameTarget ?? this.config.cnameTarget,
            ttl: 300,
          }
        : {
            method: 'TXT' as const,
            name: `_shieldx-challenge.${domain.domain}`,
            fqdn: `_shieldx-challenge.${domain.domain}`,
            value: `shieldx-verification=${domain.token}`,
            ttl: 300,
          };
    return {
      verified,
      verification,
      cutover: {
        type: 'CNAME' as const,
        name: 'www',
        fqdn: `www.${domain.domain}`,
        value: this.config.cnameTarget,
        ttl: 300,
        apexNote:
          'Apex/root domains usually cannot use a CNAME. Configure an ALIAS/ANAME record or move the apex to a provider that supports one.',
      },
      note: 'ShieldX never changes your DNS. These records are instructions for your DNS provider; the local build does not operate a public edge.',
    };
  }

  private view(website: OnboardingWebsite, extra: Record<string, unknown> = {}): OnboardingView {
    const domain = this.primaryDomain(website);
    const origin = this.primaryOrigin(website);
    const certificate = this.activeCertificate(website) ?? website.sslCertificates[0] ?? null;
    return {
      websiteId: website.id,
      name: website.name,
      domain: website.domain,
      state: website.onboardingState,
      status: website.status,
      nextStep: this.nextStep(website),
      requirements: this.requirements(website),
      primaryDomain: domain,
      domains: website.domains,
      origin: this.sanitizeOrigin(origin),
      certificate,
      dns: this.dnsInstructions(domain),
      health: {
        status: website.health,
        message: website.healthMessage,
        lastCheckedAt: website.lastHealthCheckAt,
        lastTrafficAt: website.lastTrafficAt,
      },
      proxy: {
        status: website.proxyStatus,
        detail: website.proxyStatusDetail,
        trafficVerifiedAt: website.trafficVerifiedAt,
        protectionActivatedAt: website.protectionActivatedAt,
      },
      failureReason: website.onboardingFailureReason,
      simulation: {
        tls: this.config.simulatedTls,
        note: this.config.simulatedTls
          ? 'TLS certificates are issued by a local simulated authority and are not publicly trusted.'
          : 'No production certificate authority is configured in this build.',
      },
      ...extra,
    };
  }

  async getStatus(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    const website = await this.load(access, auth, websiteId);
    return this.view(website);
  }

  async start(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      present(website, 'Website not found');
      if (website.onboardingState === OnboardingState.suspended) {
        throw errors.conflict('Resume onboarding before starting it again');
      }
      if (website.onboardingState === OnboardingState.protected) {
        return this.view(website);
      }

      let domain = website.domains.find((item) => item.isPrimary) ?? website.domains[0] ?? null;
      if (!domain) {
        domain = await tx.domainVerification.create({
          data: {
            organizationId: access.organizationId,
            websiteId,
            domain: website.domain,
            method: 'TXT',
            token: randomBytes(24).toString('hex'),
            isPrimary: true,
            cnameTarget: this.config.cnameTarget,
          },
        });
      } else if (domain.status !== DomainVerificationStatus.VERIFIED) {
        domain = await tx.domainVerification.update({
          where: { id: domain.id },
          data: {
            cnameTarget: domain.cnameTarget ?? this.config.cnameTarget,
            failureReason: null,
          },
        });
      }

      const state =
        domain.status === DomainVerificationStatus.VERIFIED
          ? OnboardingState.verified
          : OnboardingState.pending_verification;
      await tx.website.update({
        where: { id: websiteId },
        data: {
          onboardingState: state,
          onboardingStartedAt: website.onboardingStartedAt ?? new Date(),
          onboardingFailureReason: null,
          suspendedAt: null,
        },
      });
      await this.recordAudit(tx, access, auth, 'onboarding.started', 'website', websiteId, {
        domain: domain.domain,
        state,
      });

      const updated = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(updated);
    });
  }

  async verifyDomain(
    access: OrganizationAccess,
    auth: AuthContext,
    websiteId: string,
    domainId?: string,
  ) {
    const website = await this.load(access, auth, websiteId);
    if (website.onboardingState === OnboardingState.suspended) {
      throw errors.conflict('Resume onboarding before verifying a domain');
    }
    const domain = domainId
      ? (website.domains.find((item) => item.id === domainId) ?? null)
      : this.primaryDomain(website);
    present(domain, 'Domain not found');
    if (domain.status === DomainVerificationStatus.VERIFIED) {
      return this.view(website, { verification: { verified: true, alreadyVerified: true } });
    }

    const result = await this.probe.verifyDomain({
      domain: domain.domain,
      token: domain.token,
      method: domain.method === 'CNAME' ? 'CNAME' : 'TXT',
      cnameTarget: domain.cnameTarget ?? this.config.cnameTarget,
    });

    return this.run(access, auth, async (tx) => {
      const attemptAt = new Date();
      const updatedDomain = await tx.domainVerification.update({
        where: { id: domain.id },
        data: {
          status: result.verified
            ? DomainVerificationStatus.VERIFIED
            : DomainVerificationStatus.FAILED,
          verifiedAt: result.verified ? attemptAt : domain.verifiedAt,
          lastCheckedAt: attemptAt,
          verificationAttempts: { increment: 1 },
          failureReason: result.verified ? null : (result.reason ?? null),
          dnsResult: {
            method: result.method,
            records: result.records,
            addresses: result.addresses,
            verified: result.verified,
            checkedAt: attemptAt.toISOString(),
          } as Prisma.InputJsonValue,
        },
      });

      const remainingDomains = await tx.domainVerification.findMany({
        where: { websiteId, organizationId: access.organizationId },
        select: { id: true, status: true, isPrimary: true },
      });
      const primaryVerified = remainingDomains
        .filter((item) => item.isPrimary)
        .every((item) => item.status === DomainVerificationStatus.VERIFIED);
      const anyVerified = remainingDomains.some(
        (item) => item.status === DomainVerificationStatus.VERIFIED,
      );

      const wasProtected = website.onboardingState === OnboardingState.protected;
      const keepProtected = wasProtected && (!domain.isPrimary || result.verified);

      await tx.website.update({
        where: { id: websiteId },
        data: result.verified
          ? {
              onboardingState: wasProtected
                ? OnboardingState.protected
                : primaryVerified && anyVerified
                  ? OnboardingState.verified
                  : OnboardingState.pending_verification,
              onboardingFailureReason: null,
              ...(wasProtected
                ? {
                    status: WebsiteStatus.PROTECTED,
                    proxyStatus: ProxyStatus.routing,
                    proxyStatusDetail: 'Traffic is reaching the ShieldX edge target',
                  }
                : {}),
            }
          : keepProtected
            ? {
                // A failure on a secondary domain must not take an already
                // protected primary domain out of service.
                onboardingState: OnboardingState.protected,
                onboardingFailureReason: null,
              }
            : {
                onboardingState: OnboardingState.failed,
                onboardingFailureReason: result.reason ?? 'Domain ownership verification failed',
                ...(wasProtected
                  ? {
                      status: WebsiteStatus.MONITORING,
                      proxyStatus: ProxyStatus.bypassed,
                      proxyStatusDetail:
                        'Protection was deactivated because the primary domain failed verification',
                      protectionActivatedAt: null,
                    }
                  : {}),
              },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        result.verified ? 'onboarding.domain_verified' : 'onboarding.domain_failed',
        'domain_verification',
        updatedDomain.id,
        { domain: updatedDomain.domain, method: result.method },
      );

      const refreshed = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(refreshed, { verification: result });
    });
  }

  async configureOrigin(
    access: OrganizationAccess,
    auth: AuthContext,
    websiteId: string,
    input: ConfigureOriginInput,
  ) {
    let hostname: string;
    let port: number;
    try {
      hostname = assertSafeHostname(input.hostname);
      port = assertAllowedPort(input.port, this.config.allowedPorts);
    } catch (error) {
      if (error instanceof UnsafeTargetError) {
        throw errors.validation({ hostname: error.reason });
      }
      throw error;
    }

    const website = await this.load(access, auth, websiteId);
    if (website.onboardingState === OnboardingState.suspended) {
      throw errors.conflict('Resume onboarding before configuring an origin');
    }
    const domain = this.primaryDomain(website);
    if (!domain || domain.status !== DomainVerificationStatus.VERIFIED) {
      throw errors.conflict('Verify domain ownership before configuring an origin');
    }

    const credentials =
      input.authType === OriginAuthType.none
        ? null
        : this.secretBox.encrypt(
            JSON.stringify(
              input.authType === OriginAuthType.basic
                ? { username: input.username, password: input.password }
                : { token: input.token },
            ),
          );
    const existing = this.primaryOrigin(website);

    return this.run(access, auth, async (tx) => {
      if (existing) {
        const duplicate = await tx.originServer.findFirst({
          where: {
            websiteId,
            hostname,
            port,
            id: { not: existing.id },
          },
          select: { id: true },
        });
        if (duplicate) {
          throw errors.conflict('This origin server is already registered');
        }
      }

      const data = {
        label: input.label,
        hostname,
        port,
        protocol: input.protocol,
        tlsVerify: input.tlsVerify,
        tlsServerName: input.tlsServerName ?? null,
        authType: input.authType,
        username: input.authType === OriginAuthType.basic ? (input.username ?? null) : null,
        encryptedCredentials: credentials,
        verificationStatus: OriginVerificationStatus.unverified,
        verifiedAt: null,
        failureReason: null,
        health: 'unknown',
        resolvedIps: [] as string[],
        lastResolvedAt: null,
      };

      const origin = existing
        ? await tx.originServer.update({ where: { id: existing.id }, data })
        : await tx.originServer.create({
            data: {
              ...data,
              organizationId: access.organizationId,
              websiteId,
            },
          });

      await tx.website.update({
        where: { id: websiteId },
        data: {
          onboardingState: OnboardingState.origin_pending,
          onboardingStartedAt: website.onboardingStartedAt ?? new Date(),
          onboardingCompletedAt: null,
          onboardingFailureReason: null,
          proxyStatus: ProxyStatus.not_configured,
          proxyStatusDetail: null,
          trafficVerifiedAt: null,
          protectionActivatedAt: null,
          status: WebsiteStatus.MONITORING,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        existing ? 'onboarding.origin_updated' : 'onboarding.origin_configured',
        'origin_server',
        origin.id,
        {
          hostname: origin.hostname,
          port: origin.port,
          protocol: origin.protocol,
          authType: origin.authType,
        },
      );

      const refreshed = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(refreshed);
    });
  }

  async verifyOrigin(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    const website = await this.load(access, auth, websiteId);
    if (website.onboardingState === OnboardingState.suspended) {
      throw errors.conflict('Resume onboarding before verifying an origin');
    }
    const origin = this.primaryOrigin(website);
    present(origin, 'Configure an origin server first');
    const domain = this.primaryDomain(website);
    if (!domain || domain.status !== DomainVerificationStatus.VERIFIED) {
      throw errors.conflict('Verify domain ownership before verifying the origin');
    }

    let authorization: string | null = null;
    try {
      if (origin.authType === OriginAuthType.basic && origin.encryptedCredentials) {
        const credentials = JSON.parse(this.secretBox.decrypt(origin.encryptedCredentials)) as {
          username?: string;
          password?: string;
        };
        authorization = `Basic ${Buffer.from(
          `${credentials.username ?? ''}:${credentials.password ?? ''}`,
        ).toString('base64')}`;
      } else if (origin.authType === OriginAuthType.bearer && origin.encryptedCredentials) {
        const credentials = JSON.parse(this.secretBox.decrypt(origin.encryptedCredentials)) as {
          token?: string;
        };
        authorization = `Bearer ${credentials.token ?? ''}`;
      }
    } catch {
      throw errors.conflict(
        'Stored origin credentials could not be decrypted; reconfigure the origin before verifying it',
      );
    }

    const result = await this.probe.verifyOrigin({
      hostname: origin.hostname,
      port: origin.port,
      protocol: origin.protocol === 'http' ? 'http' : 'https',
      tlsVerify: origin.tlsVerify,
      tlsServerName: origin.tlsServerName,
      authorization,
    });

    return this.run(access, auth, async (tx) => {
      const checkedAt = new Date();
      const wasProtected = website.onboardingState === OnboardingState.protected;
      const updatedOrigin = await tx.originServer.update({
        where: { id: origin.id },
        data: {
          verificationStatus: result.reachable
            ? OriginVerificationStatus.verified
            : OriginVerificationStatus.failed,
          verifiedAt: result.reachable ? checkedAt : origin.verifiedAt,
          lastCheckedAt: checkedAt,
          lastResolvedAt: checkedAt,
          latencyMs: result.latencyMs,
          resolvedIps: result.resolvedIps,
          health: result.reachable ? 'healthy' : 'down',
          failureReason: result.reachable ? null : (result.reason ?? null),
        },
      });

      // A successful re-verification must not silently drop an already
      // protected website back into the certificate step. A failed
      // re-verification must deactivate protection instead of leaving a
      // website marked PROTECTED while its origin is unreachable.
      await tx.website.update({
        where: { id: websiteId },
        data: result.reachable
          ? {
              onboardingState: wasProtected
                ? OnboardingState.protected
                : OnboardingState.ssl_pending,
              onboardingFailureReason: null,
              health: WebsiteHealth.healthy,
              healthMessage: 'Origin connectivity validated',
              lastHealthCheckAt: checkedAt,
              ...(wasProtected
                ? {
                    status: WebsiteStatus.PROTECTED,
                    proxyStatus: ProxyStatus.routing,
                    proxyStatusDetail: 'Traffic is reaching the ShieldX edge target',
                    protectionActivatedAt: website.protectionActivatedAt ?? checkedAt,
                  }
                : {}),
            }
          : {
              onboardingState: OnboardingState.failed,
              onboardingFailureReason: result.reason ?? 'Origin connectivity validation failed',
              health: WebsiteHealth.down,
              healthMessage: result.reason ?? 'Origin is unreachable',
              lastHealthCheckAt: checkedAt,
              ...(wasProtected
                ? {
                    status: WebsiteStatus.MONITORING,
                    proxyStatus: ProxyStatus.bypassed,
                    proxyStatusDetail:
                      'Protection was deactivated because origin re-verification failed',
                    protectionActivatedAt: null,
                  }
                : {}),
            },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        result.reachable ? 'onboarding.origin_verified' : 'onboarding.origin_failed',
        'origin_server',
        updatedOrigin.id,
        {
          hostname: updatedOrigin.hostname,
          port: updatedOrigin.port,
          statusCode: result.statusCode ?? null,
        },
      );

      const refreshed = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(refreshed, { connectivity: result });
    });
  }

  async provisionCertificate(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      present(website, 'Website not found');
      if (website.onboardingState === OnboardingState.suspended) {
        throw errors.conflict('Resume onboarding before provisioning a certificate');
      }
      const requirements = this.requirements(website);
      if (!requirements.domainVerified) {
        throw errors.conflict('Domain ownership must be verified before requesting a certificate');
      }
      if (!requirements.originVerified) {
        throw errors.conflict(
          'Origin connectivity must be verified before requesting a certificate',
        );
      }
      if (!this.config.simulatedTls) {
        throw errors.conflict(
          'No production certificate authority is configured; enable ONBOARDING_SIMULATED_TLS for local use',
        );
      }

      const existing = this.activeCertificate(website);
      const wasProtected = website.onboardingState === OnboardingState.protected;
      let certificate: SslCertificate;
      if (existing) {
        certificate = existing;
      } else {
        const now = new Date();
        const expiresAt = new Date(
          now.getTime() + this.config.tlsValidityDays * 24 * 60 * 60 * 1000,
        );
        const renewalAt = new Date(
          now.getTime() + this.config.tlsRenewalDays * 24 * 60 * 60 * 1000,
        );
        const serialNumber = `sx-sim-${randomBytes(10).toString('hex')}`;
        const fingerprint = createHash('sha256')
          .update(`${websiteId}:${serialNumber}`)
          .digest('hex');
        certificate = await tx.sslCertificate.create({
          data: {
            organizationId: access.organizationId,
            websiteId,
            issuer: this.config.tlsIssuer,
            serialNumber,
            fingerprint,
            keyAlgorithm: 'ECDSA P-256',
            issuedAt: now,
            expiresAt,
            renewalAt,
            status: SslStatus.ACTIVE,
            autoRenew: true,
            simulated: true,
          },
        });
      }

      await tx.website.update({
        where: { id: websiteId },
        data: {
          // Re-provisioning a certificate for an already protected website
          // must not move it back to the DNS-cutover step.
          onboardingState: wasProtected ? OnboardingState.protected : OnboardingState.ready_for_dns,
          onboardingFailureReason: null,
          ...(wasProtected
            ? {
                status: WebsiteStatus.PROTECTED,
                proxyStatus: ProxyStatus.routing,
                proxyStatusDetail: 'Traffic is reaching the ShieldX edge target',
              }
            : {
                proxyStatus: ProxyStatus.pending,
                proxyStatusDetail: 'Waiting for DNS cutover to the ShieldX edge target',
              }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'onboarding.certificate_provisioned',
        'ssl_certificate',
        certificate.id,
        { issuer: certificate.issuer, simulated: certificate.simulated },
      );

      const refreshed = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(refreshed, {
        certificateProvisioned: true,
        simulationNotice:
          'This certificate is generated locally by a simulated authority and is not publicly trusted.',
      });
    });
  }

  async getDnsInstructions(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    const website = await this.load(access, auth, websiteId);
    return {
      websiteId,
      domain: website.domain,
      state: website.onboardingState,
      instructions: this.dnsInstructions(this.primaryDomain(website)),
    };
  }

  async verifyTraffic(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    const website = await this.load(access, auth, websiteId);
    if (website.onboardingState === OnboardingState.suspended) {
      throw errors.conflict('Resume onboarding before verifying traffic');
    }
    const domain = this.primaryDomain(website);
    const origin = this.primaryOrigin(website);
    const certificate = this.activeCertificate(website);
    const missing: string[] = [];
    if (!domain || domain.status !== DomainVerificationStatus.VERIFIED) {
      missing.push('verified domain');
    }
    if (!origin || origin.verificationStatus !== OriginVerificationStatus.verified) {
      missing.push('verified origin');
    }
    if (!certificate) {
      missing.push('active certificate');
    }
    if (missing.length > 0) {
      throw errors.conflict(
        `Traffic cannot be verified until the following are complete: ${missing.join(', ')}`,
      );
    }

    const result = await this.probe.verifyTraffic({
      domain: domain!.domain,
      cnameTarget: this.config.cnameTarget,
    });

    return this.run(access, auth, async (tx) => {
      const checkedAt = new Date();
      if (result.verified) {
        await tx.website.update({
          where: { id: websiteId },
          data: {
            onboardingState: OnboardingState.protected,
            onboardingCompletedAt: checkedAt,
            onboardingFailureReason: null,
            protectionActivatedAt: checkedAt,
            trafficVerifiedAt: checkedAt,
            lastTrafficAt: checkedAt,
            lastHealthCheckAt: checkedAt,
            proxyStatus: ProxyStatus.routing,
            proxyStatusDetail: 'Traffic is reaching the ShieldX edge target',
            health: WebsiteHealth.healthy,
            healthMessage: 'Protection is active and traffic is routed through ShieldX',
            status: WebsiteStatus.PROTECTED,
            suspendedAt: null,
          },
        });
        await this.recordAudit(
          tx,
          access,
          auth,
          'onboarding.traffic_verified',
          'website',
          websiteId,
          { domain: domain!.domain, cnameChain: result.cnameChain },
        );
        await this.recordAudit(tx, access, auth, 'website.protected', 'website', websiteId, {
          domain: domain!.domain,
        });
      } else {
        await tx.website.update({
          where: { id: websiteId },
          data: {
            onboardingState: OnboardingState.proxy_verification,
            onboardingFailureReason: null,
            trafficVerifiedAt: null,
            protectionActivatedAt: null,
            lastHealthCheckAt: checkedAt,
            proxyStatus: result.cnameChain.length > 0 ? ProxyStatus.bypassed : ProxyStatus.pending,
            proxyStatusDetail:
              result.reason ?? 'Traffic has not reached the ShieldX edge target yet',
            health: WebsiteHealth.degraded,
            healthMessage: result.reason ?? 'Traffic has not reached ShieldX yet',
            status: WebsiteStatus.MONITORING,
          },
        });
        await this.recordAudit(
          tx,
          access,
          auth,
          'onboarding.traffic_failed',
          'website',
          websiteId,
          { domain: domain!.domain, reason: result.reason ?? null },
        );
      }

      const refreshed = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(refreshed, { trafficVerification: result });
    });
  }

  async activate(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      present(website, 'Website not found');
      if (website.onboardingState === OnboardingState.suspended) {
        throw errors.conflict('Resume this website before activating protection');
      }
      if (website.onboardingState === OnboardingState.protected) {
        return this.view(website);
      }
      const requirements = this.requirements(website);
      const missing = [
        ...(requirements.domainVerified ? [] : ['verified domain']),
        ...(requirements.originVerified ? [] : ['verified origin']),
        ...(requirements.certificateActive ? [] : ['active certificate']),
        ...(requirements.trafficVerified ? [] : ['verified traffic']),
      ];
      if (missing.length > 0) {
        throw errors.conflict(
          `Protection cannot be activated until the following are complete: ${missing.join(', ')}`,
        );
      }

      const now = new Date();
      await tx.website.update({
        where: { id: websiteId },
        data: {
          onboardingState: OnboardingState.protected,
          onboardingCompletedAt: now,
          onboardingFailureReason: null,
          protectionActivatedAt: now,
          status: WebsiteStatus.PROTECTED,
          proxyStatus: ProxyStatus.routing,
          health: WebsiteHealth.healthy,
          healthMessage: 'Protection is active and traffic is routed through ShieldX',
        },
      });
      await this.recordAudit(tx, access, auth, 'website.protected', 'website', websiteId, {
        domain: website.domain,
      });
      const refreshed = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(refreshed);
    });
  }

  async suspend(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      present(website, 'Website not found');
      if (website.onboardingState === OnboardingState.suspended) {
        return this.view(website);
      }
      const now = new Date();
      await tx.website.update({
        where: { id: websiteId },
        data: {
          onboardingState: OnboardingState.suspended,
          suspendedAt: now,
          status: WebsiteStatus.PAUSED,
          proxyStatus: ProxyStatus.bypassed,
          proxyStatusDetail: 'Protection suspended by an operator',
          health: WebsiteHealth.unknown,
          healthMessage: 'Protection is suspended',
        },
      });
      await this.recordAudit(tx, access, auth, 'website.suspended', 'website', websiteId, {
        previousState: website.onboardingState,
      });
      const refreshed = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(refreshed);
    });
  }

  async resume(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      present(website, 'Website not found');
      if (website.onboardingState !== OnboardingState.suspended) {
        throw errors.conflict('This website is not suspended');
      }
      const requirements = this.requirements(website);
      let state: OnboardingState;
      if (requirements.trafficVerified && requirements.certificateActive) {
        state = OnboardingState.protected;
      } else if (requirements.certificateActive) {
        state = OnboardingState.ready_for_dns;
      } else if (requirements.originVerified) {
        state = OnboardingState.ssl_pending;
      } else if (requirements.domainVerified) {
        state = OnboardingState.origin_pending;
      } else {
        state = OnboardingState.pending_verification;
      }
      const protectedState = state === OnboardingState.protected;
      await tx.website.update({
        where: { id: websiteId },
        data: {
          onboardingState: state,
          suspendedAt: null,
          status: protectedState ? WebsiteStatus.PROTECTED : WebsiteStatus.MONITORING,
          proxyStatus: protectedState ? ProxyStatus.routing : ProxyStatus.pending,
          proxyStatusDetail: protectedState
            ? 'Traffic is reaching the ShieldX edge target'
            : 'Waiting for DNS cutover to the ShieldX edge target',
          health: WebsiteHealth.unknown,
          healthMessage: null,
        },
      });
      await this.recordAudit(tx, access, auth, 'website.resumed', 'website', websiteId, {
        state,
      });
      const refreshed = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(refreshed);
    });
  }

  async health(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    const website = await this.load(access, auth, websiteId);
    const origin = this.primaryOrigin(website);
    return {
      websiteId,
      state: website.onboardingState,
      health: {
        status: website.health,
        message: website.healthMessage,
        lastCheckedAt: website.lastHealthCheckAt,
        lastTrafficAt: website.lastTrafficAt,
      },
      origin: origin
        ? {
            id: origin.id,
            hostname: origin.hostname,
            port: origin.port,
            protocol: origin.protocol,
            health: origin.health,
            verificationStatus: origin.verificationStatus,
            latencyMs: origin.latencyMs,
            lastCheckedAt: origin.lastCheckedAt,
            resolvedIps: origin.resolvedIps,
          }
        : null,
      certificate: this.activeCertificate(website),
      proxy: {
        status: website.proxyStatus,
        detail: website.proxyStatusDetail,
        trafficVerifiedAt: website.trafficVerifiedAt,
      },
      checkedAt: new Date(),
    };
  }

  async proxyStatus(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    const website = await this.load(access, auth, websiteId);
    return {
      websiteId,
      state: website.onboardingState,
      proxy: {
        status: website.proxyStatus,
        detail: website.proxyStatusDetail,
        trafficVerifiedAt: website.trafficVerifiedAt,
        lastTrafficAt: website.lastTrafficAt,
        protectionActivatedAt: website.protectionActivatedAt,
      },
      nextStep: this.nextStep(website),
    };
  }

  async diagnostics(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    const website = await this.load(access, auth, websiteId);
    const origin = this.primaryOrigin(website);
    const domain = this.primaryDomain(website);
    let bypass: OriginBypassResult | null = null;
    if (origin) {
      bypass = await this.probe.diagnoseOriginBypass({
        hostname: origin.hostname,
        port: origin.port,
        protocol: origin.protocol === 'http' ? 'http' : 'https',
        tlsVerify: origin.tlsVerify,
        tlsServerName: origin.tlsServerName,
      });
    }
    return {
      websiteId,
      state: website.onboardingState,
      health: {
        status: website.health,
        message: website.healthMessage,
        lastCheckedAt: website.lastHealthCheckAt,
      },
      proxy: {
        status: website.proxyStatus,
        detail: website.proxyStatusDetail,
        trafficVerifiedAt: website.trafficVerifiedAt,
      },
      origin: this.sanitizeOrigin(origin),
      originBypass: bypass,
      certificate: this.activeCertificate(website),
      dns: this.dnsInstructions(domain),
      simulation: {
        tls: this.config.simulatedTls,
        note: 'Origin bypass diagnostics run from the control plane with SSRF protections; results are not a substitute for network firewall policy.',
      },
    };
  }

  async listDomains(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    const website = await this.load(access, auth, websiteId);
    return page(website.domains, website.domains.length, {
      limit: website.domains.length,
      offset: 0,
    });
  }

  async addDomain(
    access: OrganizationAccess,
    auth: AuthContext,
    websiteId: string,
    input: AddDomainInput,
  ) {
    const website = await this.load(access, auth, websiteId);
    if (website.onboardingState === OnboardingState.suspended) {
      throw errors.conflict('Resume onboarding before adding a domain');
    }
    if (website.domains.some((domain) => domain.domain === input.domain)) {
      throw errors.conflict('This domain is already attached to the website');
    }
    return this.run(access, auth, async (tx) => {
      const domain = await tx.domainVerification.create({
        data: {
          organizationId: access.organizationId,
          websiteId,
          domain: input.domain,
          method: input.method,
          token: randomBytes(24).toString('hex'),
          isPrimary: website.domains.length === 0,
          cnameTarget: this.config.cnameTarget,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'onboarding.domain_added',
        'domain_verification',
        domain.id,
        { domain: domain.domain, method: domain.method },
      );
      const refreshed = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(refreshed);
    });
  }

  async removeDomain(
    access: OrganizationAccess,
    auth: AuthContext,
    websiteId: string,
    domainId: string,
  ) {
    assertValidId(domainId);
    const website = await this.load(access, auth, websiteId);
    const domain = website.domains.find((item) => item.id === domainId) ?? null;
    present(domain, 'Domain not found');
    if (website.domains.length <= 1) {
      throw errors.conflict('A website must keep at least one domain');
    }
    if (domain!.isPrimary && website.onboardingState === OnboardingState.protected) {
      throw errors.conflict('Suspend protection before removing the primary domain');
    }

    return this.run(access, auth, async (tx) => {
      await tx.domainVerification.delete({ where: { id: domainId } });
      let replacement: DomainVerification | null = null;
      if (domain!.isPrimary) {
        replacement =
          (await tx.domainVerification.findFirst({
            where: { websiteId, organizationId: access.organizationId },
            orderBy: [{ createdAt: 'asc' }],
          })) ?? null;
        if (replacement) {
          replacement = await tx.domainVerification.update({
            where: { id: replacement.id },
            data: { isPrimary: true },
          });
        }
      }
      if (domain!.isPrimary) {
        await tx.website.update({
          where: { id: websiteId },
          data: {
            domain: replacement?.domain ?? website.domain,
            onboardingState:
              replacement?.status === DomainVerificationStatus.VERIFIED
                ? OnboardingState.verified
                : OnboardingState.pending_verification,
            onboardingCompletedAt: null,
            protectionActivatedAt: null,
            trafficVerifiedAt: null,
            proxyStatus: ProxyStatus.not_configured,
            proxyStatusDetail: null,
            status: WebsiteStatus.MONITORING,
          },
        });
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'onboarding.domain_removed',
        'domain_verification',
        domainId,
        { domain: domain!.domain },
      );
      const refreshed = await tx.website.findFirstOrThrow({
        where: { id: websiteId, organizationId: access.organizationId },
        include: ONBOARDING_INCLUDE,
      });
      return this.view(refreshed);
    });
  }
}
