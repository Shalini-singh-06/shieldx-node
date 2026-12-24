import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { promises as dns } from 'node:dns';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import type { LookupAddress } from 'node:dns';
import {
  assertAllowedPort,
  assertPublicAddress,
  assertSafeHostname,
  selectPinnedAddress,
  validateResolvedAddresses,
  type SafeAddress,
} from './ssrf';

export const NETWORK_PROBE = Symbol('NETWORK_PROBE');

export type DomainVerificationMethod = 'TXT' | 'CNAME';

export interface DomainProbeInput {
  domain: string;
  token: string;
  method: DomainVerificationMethod;
  cnameTarget: string;
}

export interface DomainProbeResult {
  verified: boolean;
  method: DomainVerificationMethod;
  records: string[];
  addresses: string[];
  reason?: string;
}

export interface OriginProbeInput {
  hostname: string;
  port: number;
  protocol: 'http' | 'https';
  tlsVerify: boolean;
  tlsServerName?: string | null;
  authorization?: string | null;
}

export interface OriginProbeResult {
  reachable: boolean;
  statusCode?: number;
  latencyMs: number;
  resolvedIps: string[];
  reason?: string;
}

export interface TrafficProbeInput {
  domain: string;
  cnameTarget: string;
}

export interface TrafficProbeResult {
  verified: boolean;
  cnameChain: string[];
  addresses: string[];
  edgeReached: boolean;
  reason?: string;
}

export interface OriginBypassInput {
  hostname: string;
  port: number;
  protocol: 'http' | 'https';
  tlsVerify: boolean;
  tlsServerName?: string | null;
}

export interface OriginBypassResult {
  originReachable: boolean;
  resolvedIps: string[];
  risk: 'low' | 'medium' | 'high' | 'unknown';
  findings: string[];
  recommendations: string[];
}

export interface NetworkProbe {
  verifyDomain(input: DomainProbeInput): Promise<DomainProbeResult>;
  verifyOrigin(input: OriginProbeInput): Promise<OriginProbeResult>;
  verifyTraffic(input: TrafficProbeInput): Promise<TrafficProbeResult>;
  diagnoseOriginBypass(input: OriginBypassInput): Promise<OriginBypassResult>;
}

interface ProbeConfig {
  timeoutMs: number;
  allowedPorts: number[];
}

interface PinnedResponse {
  statusCode: number;
  latencyMs: number;
}

function isDnsNotFound(error: unknown): boolean {
  const code = (error as { code?: string } | null)?.code;
  return code === 'ENOTFOUND' || code === 'ENODATA' || code === 'ENOTIMP';
}

@Injectable()
export class SystemNetworkProbe implements NetworkProbe {
  private readonly config: ProbeConfig;

  constructor(configService: ConfigService) {
    this.config = {
      timeoutMs: configService.get<number>('ONBOARDING_PROBE_TIMEOUT_MS') ?? 5_000,
      allowedPorts: configService.get<number[]>('ONBOARDING_ALLOWED_PORTS') ?? [
        80, 443, 8080, 8443,
      ],
    };
  }

  private async resolve(hostname: string): Promise<SafeAddress[]> {
    const safe = assertSafeHostname(hostname);
    const answers = await dns.lookup(safe, { all: true, verbatim: true });
    return validateResolvedAddresses(answers.map((answer) => answer.address));
  }

  private request(
    protocol: 'http' | 'https',
    hostname: string,
    port: number,
    pinned: SafeAddress,
    options: {
      path: string;
      method: 'GET' | 'HEAD';
      tlsVerify: boolean;
      tlsServerName?: string | null;
      authorization?: string | null;
      timeoutMs: number;
    },
  ): Promise<PinnedResponse> {
    return new Promise((resolve, reject) => {
      const client = protocol === 'https' ? httpsRequest : httpRequest;
      const startedAt = Date.now();
      const lookup = (
        _hostname: string,
        _options: unknown,
        callback: (error: NodeJS.ErrnoException | null, address: string, family: number) => void,
      ) => callback(null, pinned.address, pinned.family);

      const request = client(
        {
          hostname,
          port,
          path: options.path,
          method: options.method,
          protocol: protocol === 'https' ? 'https:' : 'http:',
          headers: {
            host: port === (protocol === 'https' ? 443 : 80) ? hostname : `${hostname}:${port}`,
            'user-agent': 'ShieldX-Origin-Probe/1.0',
            accept: '*/*',
            ...(options.authorization ? { authorization: options.authorization } : {}),
          },
          // Pin the already validated address so a second DNS answer cannot
          // rebind the connection to an internal target.
          lookup: lookup as never,
          ...(protocol === 'https'
            ? {
                servername: options.tlsServerName || hostname,
                rejectUnauthorized: options.tlsVerify,
              }
            : {}),
        },
        (response) => {
          response.resume();
          response.on('end', () => {
            resolve({
              statusCode: response.statusCode ?? 0,
              latencyMs: Date.now() - startedAt,
            });
          });
        },
      );

      request.setTimeout(options.timeoutMs, () => {
        request.destroy(new Error('Probe timed out'));
      });
      request.on('error', (error) => {
        reject(error);
      });
      request.end();
    });
  }

  async verifyDomain(input: DomainProbeInput): Promise<DomainProbeResult> {
    try {
      if (input.method === 'CNAME') {
        const target = assertSafeHostname(input.cnameTarget);
        const records = await dns.resolveCname(input.domain);
        const normalized = records.map((record) => record.toLowerCase().replace(/\.$/, ''));
        const verified = normalized.some(
          (record) => record === target || record.endsWith(`.${target}`),
        );
        return {
          verified,
          method: 'CNAME',
          records: normalized,
          addresses: [],
          ...(verified ? {} : { reason: `No CNAME record points at ${target}` }),
        };
      }

      const verificationHost = `_shieldx-challenge.${input.domain}`;
      const answer = await dns.resolveTxt(verificationHost);
      const records = answer.map((chunks) => chunks.join(''));
      const verified = records.some(
        (record) =>
          record.trim() === `shieldx-verification=${input.token}` || record.includes(input.token),
      );
      return {
        verified,
        method: 'TXT',
        records,
        addresses: [],
        ...(verified
          ? {}
          : { reason: 'The verification TXT record was not found or did not match' }),
      };
    } catch (error) {
      if (isDnsNotFound(error)) {
        return {
          verified: false,
          method: input.method,
          records: [],
          addresses: [],
          reason:
            input.method === 'CNAME'
              ? 'No CNAME record was found for this domain'
              : 'No verification TXT record was found; DNS may not have propagated yet',
        };
      }
      return {
        verified: false,
        method: input.method,
        records: [],
        addresses: [],
        reason: error instanceof Error ? error.message : 'DNS lookup failed',
      };
    }
  }

  async verifyOrigin(input: OriginProbeInput): Promise<OriginProbeResult> {
    try {
      assertAllowedPort(input.port, this.config.allowedPorts);
      const addresses = await this.resolve(input.hostname);
      const pinned = selectPinnedAddress(addresses);
      const response = await this.request(
        input.protocol,
        assertSafeHostname(input.hostname),
        input.port,
        pinned,
        {
          path: '/',
          method: 'HEAD',
          tlsVerify: input.tlsVerify,
          tlsServerName: input.tlsServerName,
          authorization: input.authorization,
          timeoutMs: this.config.timeoutMs,
        },
      );
      const reachable = response.statusCode > 0 && response.statusCode < 500;
      return {
        reachable,
        statusCode: response.statusCode,
        latencyMs: response.latencyMs,
        resolvedIps: addresses.map((address) => address.address),
        ...(reachable ? {} : { reason: `Origin responded with HTTP ${response.statusCode}` }),
      };
    } catch (error) {
      return {
        reachable: false,
        latencyMs: 0,
        resolvedIps: [],
        reason: error instanceof Error ? error.message : 'Origin connection failed',
      };
    }
  }

  async verifyTraffic(input: TrafficProbeInput): Promise<TrafficProbeResult> {
    const target = assertSafeHostname(input.cnameTarget);
    const chain: string[] = [];
    const addresses: string[] = [];
    try {
      let current = input.domain.toLowerCase().replace(/\.$/, '');
      for (let depth = 0; depth < 5; depth += 1) {
        let records: string[];
        try {
          records = await dns.resolveCname(current);
        } catch (error) {
          if (isDnsNotFound(error)) {
            break;
          }
          throw error;
        }
        const next = records.map((record) => record.toLowerCase().replace(/\.$/, ''));
        chain.push(...next);
        if (next.some((record) => record === target || record.endsWith(`.${target}`))) {
          break;
        }
        const first = next[0];
        if (!first) {
          break;
        }
        current = first;
      }

      try {
        const answers = await dns.lookup(input.domain, { all: true, verbatim: true });
        for (const answer of answers) {
          try {
            addresses.push(assertPublicAddress(answer.address).address);
          } catch {
            // A mixed DNS answer must never be treated as safe traffic.
          }
        }
      } catch {
        // Address resolution is supplemental; CNAME evidence is authoritative.
      }

      const verified = chain.some((record) => record === target || record.endsWith(`.${target}`));
      return {
        verified,
        cnameChain: chain,
        addresses,
        edgeReached: verified,
        ...(verified
          ? {}
          : { reason: `Traffic does not reach the ShieldX edge target ${target} yet` }),
      };
    } catch (error) {
      return {
        verified: false,
        cnameChain: chain,
        addresses,
        edgeReached: false,
        reason: error instanceof Error ? error.message : 'Traffic verification failed',
      };
    }
  }

  async diagnoseOriginBypass(input: OriginBypassInput): Promise<OriginBypassResult> {
    try {
      assertAllowedPort(input.port, this.config.allowedPorts);
      const addresses = await this.resolve(input.hostname);
      const pinned = selectPinnedAddress(addresses);
      const response = await this.request(
        input.protocol,
        assertSafeHostname(input.hostname),
        input.port,
        pinned,
        {
          path: '/',
          method: 'HEAD',
          tlsVerify: input.tlsVerify,
          tlsServerName: input.tlsServerName,
          timeoutMs: this.config.timeoutMs,
        },
      );
      const reachable = response.statusCode > 0 && response.statusCode < 500;
      return {
        originReachable: reachable,
        resolvedIps: addresses.map((address) => address.address),
        risk: reachable ? 'high' : 'low',
        findings: reachable
          ? [
              'The origin answered a direct probe without ShieldX in the request path.',
              'Anyone who learns the origin hostname may be able to bypass the proxy.',
            ]
          : ['The origin did not answer the direct probe from this control plane.'],
        recommendations: [
          'Allow inbound traffic to the origin only from the ShieldX egress address ranges.',
          'Keep the origin hostname private and rotate it if it has been exposed.',
          'Require TLS and an origin authentication secret for proxied requests.',
        ],
      };
    } catch (error) {
      return {
        originReachable: false,
        resolvedIps: [],
        risk: 'unknown',
        findings: [
          error instanceof Error ? error.message : 'Origin bypass probe could not complete',
        ],
        recommendations: [
          'Review the origin hostname, port and TLS settings, then run diagnostics again.',
        ],
      };
    }
  }
}

/** Test doubles can use this to build deterministic probe answers. */
export function pinnedLookupAddress(address: string): LookupAddress {
  return { address, family: address.includes(':') ? 6 : 4 };
}
