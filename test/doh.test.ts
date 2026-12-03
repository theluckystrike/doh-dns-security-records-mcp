import { describe, expect, it } from 'vitest';
import {
  checkDnssecStatus,
  checkSpfDmarcEmailAuth,
  InputError,
  lookupMxMailServers,
  lookupTxtVerificationRecords,
  resolveDnsRecord,
} from '../src/core.js';
import { normalizeProtocolVersion } from '../src/worker.js';
import { TOOL_INFO } from '../src/tools.js';
import type { FetchText } from '../src/types.js';

const mockFetch: FetchText = async (url) => {
  if (url.includes('name=_dmarc.cloudflare.com')) {
    return JSON.stringify({
      Status: 0,
      AD: true,
      Answer: [{ name: '_dmarc.cloudflare.com.', type: 16, TTL: 300, data: '"v=DMARC1; p=reject; rua=mailto:dmarc@cloudflare.com"' }],
    });
  }
  if (url.includes('type=TXT')) {
    return JSON.stringify({
      Status: 0,
      AD: true,
      Answer: [
        { name: 'cloudflare.com.', type: 16, TTL: 300, data: '"v=spf1 include:_spf.mx.cloudflare.net -all"' },
        { name: 'cloudflare.com.', type: 16, TTL: 300, data: '"google-site-verification=abc123"' },
      ],
    });
  }
  if (url.includes('type=MX')) {
    return JSON.stringify({
      Status: 0,
      AD: true,
      Answer: [
        { name: 'cloudflare.com', type: 15, TTL: 300, data: '20 mxb.global.inbound.cf-emailsecurity.net.' },
        { name: 'cloudflare.com', type: 15, TTL: 300, data: '5 mxa.global.inbound.cf-emailsecurity.net.' },
      ],
    });
  }
  if (url.includes('type=DS')) {
    return JSON.stringify({
      Status: 0,
      AD: true,
      Answer: [{ name: 'cloudflare.com.', type: 43, TTL: 3600, data: '2371 13 2 ABCD' }],
    });
  }
  if (url.includes('type=DNSKEY')) {
    return JSON.stringify({
      Status: 0,
      AD: true,
      Answer: [{ name: 'cloudflare.com.', type: 48, TTL: 3600, data: '257 3 13 KEYDATA' }],
    });
  }
  if (url.includes('type=A')) {
    return JSON.stringify({
      Status: 0,
      AD: true,
      Answer: [{ name: 'cloudflare.com.', type: 1, TTL: 300, data: '104.16.132.229' }],
    });
  }
  throw new Error(`Unexpected URL: ${url}`);
};

describe('doh-dns-security-records-mcp', () => {
  it('registers all 5 expected tools', () => {
    expect(TOOL_INFO.map((t) => t.name)).toEqual([
      'resolve_dns_record',
      'check_spf_dmarc_email_auth',
      'check_dnssec_status',
      'lookup_mx_mail_servers',
      'lookup_txt_verification_records',
    ]);
  });

  it('resolveDnsRecord resolves A records via Google DoH', async () => {
    const res = await resolveDnsRecord(mockFetch, { domain: 'cloudflare.com', record_type: 'A' });
    expect(res.status_name).toBe('NOERROR');
    expect(res.answers[0].data).toBe('104.16.132.229');
  });

  it('resolveDnsRecord rejects unsupported record_type', async () => {
    await expect(resolveDnsRecord(mockFetch, { domain: 'cloudflare.com', record_type: 'INVALID' })).rejects.toThrow(InputError);
  });

  it('resolveDnsRecord rejects invalid domain', async () => {
    await expect(resolveDnsRecord(mockFetch, { domain: 'localhost' })).rejects.toThrow(InputError);
  });

  it('checkSpfDmarcEmailAuth parses enforced SPF and DMARC policies', async () => {
    const res = await checkSpfDmarcEmailAuth(mockFetch, { domain: 'cloudflare.com' });
    expect(res.posture).toBe('enforced');
    expect(res.spf.policy).toBe('hardfail (-all)');
    expect(res.dmarc.policy).toBe('reject');
  });

  it('checkSpfDmarcEmailAuth rejects invalid dkim_selector', async () => {
    await expect(checkSpfDmarcEmailAuth(mockFetch, { domain: 'cloudflare.com', dkim_selector: 'bad selector!' })).rejects.toThrow(
      InputError
    );
  });

  it('checkDnssecStatus cross-checks Google and Cloudflare AD flags', async () => {
    const res = await checkDnssecStatus(mockFetch, { domain: 'cloudflare.com' });
    expect(res.dnssec_validated).toBe(true);
    expect(res.resolvers_agree).toBe(true);
    expect(res.ds_records.length).toBe(1);
  });

  it('lookupMxMailServers sorts MX by priority and infers provider', async () => {
    const res = await lookupMxMailServers(mockFetch, { domain: 'cloudflare.com' });
    expect(res.mx_records[0].priority).toBe(5);
    expect(res.inferred_providers).toContain('Cloudflare Email Security');
  });

  it('lookupTxtVerificationRecords classifies SaaS verification tokens', async () => {
    const res = await lookupTxtVerificationRecords(mockFetch, { domain: 'cloudflare.com' });
    expect(res.detected_services).toContain('Google');
    expect(res.detected_services).toContain('SPF');
  });

  it('normalizeProtocolVersion clamps 2026-07-28 to SDK version', () => {
    const req = new Request('https://example.com/mcp', {
      method: 'POST',
      headers: { 'mcp-protocol-version': '2026-07-28' },
    });
    const norm = normalizeProtocolVersion(req);
    expect(norm.headers.get('mcp-protocol-version')).not.toBe('2026-07-28');
  });
});
