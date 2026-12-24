import {
  assertAllowedPort,
  assertPublicAddress,
  assertSafeHostname,
  UnsafeTargetError,
  validateResolvedAddresses,
} from '../src/onboarding/ssrf';
import {
  buildOriginTargetPolicy,
  validateOriginTarget,
} from '../src/origins/origin-target';

describe('SSRF guard', () => {
  describe('prohibited IPv4 ranges', () => {
    it.each([
      '0.0.0.0',
      '10.1.2.3',
      '100.64.0.10',
      '127.0.0.1',
      '169.254.169.254',
      '172.16.4.4',
      '192.0.2.10',
      '192.168.1.1',
      '198.18.0.5',
      '198.51.100.7',
      '203.0.113.9',
      '224.0.0.1',
      '240.0.0.1',
      '255.255.255.255',
    ])('rejects %s', (address) => {
      expect(() => assertPublicAddress(address)).toThrow(UnsafeTargetError);
    });

    it('accepts a public IPv4 address', () => {
      expect(assertPublicAddress('93.184.216.34')).toEqual({
        address: '93.184.216.34',
        family: 4,
      });
    });
  });

  describe('prohibited IPv6 ranges', () => {
    it.each([
      '::',
      '::1',
      '2001:db8::1',
      'fc00::1',
      'fd12:3456::1',
      'fe80::1',
      'ff02::1',
      '::ffff:127.0.0.1',
      '::ffff:10.0.0.1',
    ])('rejects %s', (address) => {
      expect(() => assertPublicAddress(address)).toThrow(UnsafeTargetError);
    });

    it('accepts a global unicast IPv6 address', () => {
      expect(assertPublicAddress('2606:2800:220:1:248:1893:25c8:1946')).toEqual({
        address: '2606:2800:220:1:248:1893:25c8:1946',
        family: 6,
      });
    });
  });

  describe('hostnames', () => {
    it.each([
      'localhost',
      'app.localhost',
      'printer.local',
      'metadata.google.internal',
      'billing.internal',
      'router.home.arpa',
      'nas.lan',
    ])('rejects internal hostname %s', (hostname) => {
      expect(() => assertSafeHostname(hostname)).toThrow(UnsafeTargetError);
    });

    it('rejects malformed hostnames', () => {
      expect(() => assertSafeHostname('not a hostname')).toThrow(UnsafeTargetError);
      expect(() => assertSafeHostname('-leading.example.com')).toThrow(UnsafeTargetError);
    });

    it('accepts and normalizes public origin hostnames', () => {
      expect(assertSafeHostname(' Origin.Example.COM. ')).toBe('origin.example.com');
    });
  });

  describe('ports', () => {
    it('allows configured ports and rejects others', () => {
      expect(assertAllowedPort(443, [80, 443, 8080, 8443])).toBe(443);
      expect(() => assertAllowedPort(22, [80, 443, 8080, 8443])).toThrow(UnsafeTargetError);
      expect(() => assertAllowedPort(0, [80, 443])).toThrow(UnsafeTargetError);
      expect(() => assertAllowedPort(65_536, [80, 443])).toThrow(UnsafeTargetError);
    });
  });

  describe('DNS answers', () => {
    it('rejects an empty answer set', () => {
      expect(() => validateResolvedAddresses([])).toThrow(UnsafeTargetError);
    });

    it('rejects a mixed answer set containing an internal address', () => {
      expect(() => validateResolvedAddresses(['93.184.216.34', '127.0.0.1'])).toThrow(
        UnsafeTargetError,
      );
    });

    it('accepts a public answer set', () => {
      expect(validateResolvedAddresses(['93.184.216.34'])).toEqual([
        { address: '93.184.216.34', family: 4 },
      ]);
    });
  });
});

describe('Phase 15 S-06 origin write-time guard', () => {
  const policy = buildOriginTargetPolicy({
    allowedPorts: [80, 443, 8080, 8443],
    allowPrivateHosts: [],
  });

  it.each([
    '169.254.169.254',
    '127.0.0.1',
    '10.0.0.5',
    '100.64.0.1',
    '0.0.0.0',
    '::1',
    'localhost',
    'metadata.google.internal',
    'app.localhost',
  ])('rejects unsafe origin target %s', (hostname) => {
    expect(() => validateOriginTarget(hostname, 443, policy)).toThrow(UnsafeTargetError);
  });

  it('accepts and normalizes a public origin target', () => {
    expect(validateOriginTarget(' Origin.Example.COM. ', 8443, policy)).toEqual({
      hostname: 'origin.example.com',
      port: 8443,
      allowlistedPrivateHost: false,
    });
  });

  it('rejects a port the gateway would refuse', () => {
    expect(() => validateOriginTarget('origin.example.com', 22, policy)).toThrow(
      UnsafeTargetError,
    );
  });

  it('allows a private target only when explicitly allow-listed', () => {
    const allowlisted = buildOriginTargetPolicy({
      allowedPorts: [443],
      allowPrivateHosts: ['10.0.0.5'],
    });

    expect(validateOriginTarget('10.0.0.5', 443, allowlisted)).toEqual({
      hostname: '10.0.0.5',
      port: 443,
      allowlistedPrivateHost: true,
    });
    expect(() => validateOriginTarget('10.0.0.6', 443, allowlisted)).toThrow(UnsafeTargetError);
    expect(() => validateOriginTarget('10.0.0.5', 22, allowlisted)).toThrow(UnsafeTargetError);
  });
});
