// Pure domain logic for DNS-over-HTTPS (Google Public DNS & Cloudflare DoH JSON APIs).
import type { FetchText } from './types.js';

export const REPO = 'doh-dns-security-records-mcp';
export const BUNDLE_URL = `https://mcp.zovo.one/buy/bundle?src=gh.${REPO}`;
export const CHECK_URL = 'https://www.mcpstamp.com/check/';
export const SERVICES_URL = 'https://www.mcpstamp.com/services/#audit';
export const FREE_SERVERS_URL = 'https://www.mcpstamp.com/free-servers/';

export const GOOGLE_DOH = 'https://dns.google/resolve';
export const CLOUDFLARE_DOH = 'https://cloudflare-dns.com/dns-query';

export class InputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InputError';
  }
}

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohResponse {
  Status: number;
  TC?: boolean;
  RD?: boolean;
  RA?: boolean;
  AD?: boolean;
  CD?: boolean;
  Question?: Array<{ name: string; type: number }>;
  Answer?: DohAnswer[];
  Authority?: DohAnswer[];
  Comment?: string;
}

const VALID_TYPES = new Set([
  'A',
  'AAAA',
  'CNAME',
  'MX',
  'TXT',
  'NS',
  'SOA',
  'CAA',
  'SRV',
  'PTR',
  'DS',
  'DNSKEY',
  'TLSA',
  'HTTPS',
  'SPF',
]);

const RCODE_NAMES: Record<number, string> = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
};

function validateDomain(domain: string): string {
  const clean = domain.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '');
  if (!clean || clean.length > 253 || !/^[a-z0-9_.-]+$/.test(clean) || !clean.includes('.')) {
    throw new InputError('domain must be a valid hostname (e.g. "cloudflare.com", "_dmarc.example.com").');
  }
  return clean;
}

function unquoteTxt(data: string): string {
  const trimmed = data.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).replace(/"\s+"/g, '');
  }
  return trimmed;
}

async function queryDoh(
  fetchText: FetchText,
  domain: string,
  type: string,
  resolver: 'google' | 'cloudflare' = 'google',
  dnssec = false
): Promise<{ url: string; res: DohResponse }> {
  const base = resolver === 'cloudflare' ? CLOUDFLARE_DOH : GOOGLE_DOH;
  const sp = new URLSearchParams({ name: domain, type });
  if (dnssec) sp.set('do', '1');
  const url = `${base}?${sp.toString()}`;
  const raw = JSON.parse(await fetchText(url, { cacheTtl: 120, accept: 'application/dns-json' })) as DohResponse;
  return { url, res: raw };
}

export async function resolveDnsRecord(
  fetchText: FetchText,
  args: { domain: string; record_type?: string; resolver?: 'google' | 'cloudflare'; dnssec?: boolean }
) {
  const domain = validateDomain(args.domain);
  const type = (args.record_type ?? 'A').trim().toUpperCase();
  if (!VALID_TYPES.has(type)) {
    throw new InputError(`Unsupported record_type "${type}". Supported: ${Array.from(VALID_TYPES).join(', ')}.`);
  }
  const resolver = args.resolver ?? 'google';
  const { url, res } = await queryDoh(fetchText, domain, type, resolver, Boolean(args.dnssec));
  const answers = (res.Answer ?? []).map((a) => ({
    name: a.name,
    type: a.type,
    ttl: a.TTL,
    data: type === 'TXT' ? unquoteTxt(a.data) : a.data,
  }));
  const statusName = RCODE_NAMES[res.Status] ?? `RCODE_${res.Status}`;
  return {
    summary: `Resolved ${domain} ${type} via ${resolver} (${statusName}): ${answers.length} record(s), DNSSEC AD=${Boolean(res.AD)}.`,
    domain,
    record_type: type,
    resolver,
    status_code: res.Status,
    status_name: statusName,
    authenticated_data: Boolean(res.AD),
    answers,
    source_url: url,
  };
}

export async function checkSpfDmarcEmailAuth(
  fetchText: FetchText,
  args: { domain: string; dkim_selector?: string; resolver?: 'google' | 'cloudflare' }
) {
  const domain = validateDomain(args.domain);
  const resolver = args.resolver ?? 'google';
  const [rootTxt, dmarcTxt] = await Promise.all([
    queryDoh(fetchText, domain, 'TXT', resolver),
    queryDoh(fetchText, `_dmarc.${domain}`, 'TXT', resolver),
  ]);
  const spfRecords = (rootTxt.res.Answer ?? [])
    .map((a) => unquoteTxt(a.data))
    .filter((s) => /^v=spf1(\s|$)/i.test(s));
  const dmarcRecords = (dmarcTxt.res.Answer ?? [])
    .map((a) => unquoteTxt(a.data))
    .filter((s) => /^v=DMARC1\s*;/i.test(s));

  const spf = spfRecords[0] ?? null;
  const spfAllMatch = spf ? spf.match(/([+\-~?])all\b/i) : null;
  const spfPolicy = spfAllMatch
    ? { '-': 'hardfail (-all)', '~': 'softfail (~all)', '?': 'neutral (?all)', '+': 'pass (+all)' }[spfAllMatch[1]] ?? null
    : null;

  const dmarc = dmarcRecords[0] ?? null;
  const dmarcTags: Record<string, string> = {};
  if (dmarc) {
    for (const part of dmarc.split(';')) {
      const [k, ...rest] = part.trim().split('=');
      if (k && rest.length > 0) dmarcTags[k.trim().toLowerCase()] = rest.join('=').trim();
    }
  }

  let dkimRecord: string | null = null;
  let dkimHost: string | null = null;
  if (args.dkim_selector?.trim()) {
    const sel = args.dkim_selector.trim().toLowerCase();
    if (!/^[a-z0-9_-]{1,63}$/.test(sel)) {
      throw new InputError('dkim_selector must be alphanumeric with optional hyphens or underscores.');
    }
    dkimHost = `${sel}._domainkey.${domain}`;
    const dkimRes = await queryDoh(fetchText, dkimHost, 'TXT', resolver);
    dkimRecord = (dkimRes.res.Answer ?? []).map((a) => unquoteTxt(a.data)).find((s) => /v=DKIM1|p=/i.test(s)) ?? null;
  }

  const posture =
    spf && dmarc && (dmarcTags.p === 'reject' || dmarcTags.p === 'quarantine')
      ? 'enforced'
      : spf || dmarc
        ? 'partial'
        : 'missing';

  return {
    summary: `Email auth for ${domain} (${posture}): SPF=${spf ? spfPolicy ?? 'present' : 'missing'}, DMARC p=${dmarcTags.p ?? 'missing'}${dkimHost ? `, DKIM=${dkimRecord ? 'found' : 'missing'}` : ''}.`,
    domain,
    posture,
    spf: { present: Boolean(spf), count: spfRecords.length, policy: spfPolicy, record: spf },
    dmarc: {
      present: Boolean(dmarc),
      policy: dmarcTags.p ?? null,
      subdomain_policy: dmarcTags.sp ?? null,
      pct: dmarcTags.pct ?? null,
      rua: dmarcTags.rua ?? null,
      record: dmarc,
    },
    dkim: dkimHost ? { host: dkimHost, present: Boolean(dkimRecord), record: dkimRecord } : null,
    source_urls: [rootTxt.url, dmarcTxt.url],
  };
}

export async function checkDnssecStatus(fetchText: FetchText, args: { domain: string }) {
  const domain = validateDomain(args.domain);
  const [googleDs, cfDs, googleDnskey] = await Promise.all([
    queryDoh(fetchText, domain, 'DS', 'google', true),
    queryDoh(fetchText, domain, 'DS', 'cloudflare', true),
    queryDoh(fetchText, domain, 'DNSKEY', 'google', true),
  ]);
  const dsRecords = (googleDs.res.Answer ?? []).filter((a) => a.type === 43).map((a) => a.data);
  const dnskeyCount = (googleDnskey.res.Answer ?? []).filter((a) => a.type === 48).length;
  const googleAd = Boolean(googleDs.res.AD);
  const cloudflareAd = Boolean(cfDs.res.AD);
  const validated = googleAd && cloudflareAd && dsRecords.length > 0;

  return {
    summary: `DNSSEC for ${domain}: ${validated ? 'VALIDATED' : 'NOT VALIDATED'} (Google AD=${googleAd}, Cloudflare AD=${cloudflareAd}, DS=${dsRecords.length}, DNSKEY=${dnskeyCount}).`,
    domain,
    dnssec_validated: validated,
    google_ad: googleAd,
    cloudflare_ad: cloudflareAd,
    resolvers_agree: googleAd === cloudflareAd,
    ds_records: dsRecords,
    dnskey_count: dnskeyCount,
    source_urls: [googleDs.url, cfDs.url, googleDnskey.url],
  };
}

function inferMailProvider(host: string): string | null {
  const h = host.toLowerCase();
  if (h.includes('google.com') || h.includes('googlemail.com')) return 'Google Workspace';
  if (h.includes('outlook.com') || h.includes('protection.outlook.com')) return 'Microsoft 365';
  if (h.includes('cf-emailsecurity.net') || h.includes('mx.cloudflare.net')) return 'Cloudflare Email Security';
  if (h.includes('pphosted.com')) return 'Proofpoint';
  if (h.includes('mimecast.com')) return 'Mimecast';
  if (h.includes('amazonses.com')) return 'Amazon SES';
  if (h.includes('protonmail.ch')) return 'Proton Mail';
  if (h.includes('messagingengine.com')) return 'Fastmail';
  return null;
}

export async function lookupMxMailServers(
  fetchText: FetchText,
  args: { domain: string; resolver?: 'google' | 'cloudflare' }
) {
  const domain = validateDomain(args.domain);
  const resolver = args.resolver ?? 'cloudflare';
  const { url, res } = await queryDoh(fetchText, domain, 'MX', resolver);
  const servers = (res.Answer ?? [])
    .filter((a) => a.type === 15)
    .map((a) => {
      const parts = a.data.trim().split(/\s+/);
      const priority = Number(parts[0]);
      const exchange = (parts[1] ?? a.data).replace(/\.$/, '');
      return {
        priority: Number.isFinite(priority) ? priority : 0,
        exchange,
        ttl: a.TTL,
        provider_hint: inferMailProvider(exchange),
      };
    })
    .sort((a, b) => a.priority - b.priority);
  const providers = Array.from(new Set(servers.map((s) => s.provider_hint).filter(Boolean))) as string[];
  return {
    summary: `Found ${servers.length} MX mail server(s) for ${domain}${providers.length > 0 ? ` (${providers.join(', ')})` : ''}.`,
    domain,
    resolver,
    inferred_providers: providers,
    mx_records: servers,
    source_url: url,
  };
}

const VERIFICATION_PATTERNS: Array<{ vendor: string; re: RegExp }> = [
  { vendor: 'Google', re: /^google-site-verification=/i },
  { vendor: 'Microsoft', re: /^MS=/i },
  { vendor: 'Apple', re: /^apple-domain-verification=/i },
  { vendor: 'Atlassian', re: /^atlassian-domain-verification=/i },
  { vendor: 'Stripe', re: /^stripe-verification=/i },
  { vendor: 'Facebook/Meta', re: /^facebook-domain-verification=/i },
  { vendor: 'OpenAI', re: /^openai-domain-verification=/i },
  { vendor: 'DocuSign', re: /^docusign=/i },
  { vendor: 'Slack', re: /^slack-domain-verification=/i },
  { vendor: 'Zoom', re: /^ZOOM_verify_/i },
  { vendor: 'Cisco/Webex', re: /^cisco-ci-domain-verification=/i },
  { vendor: 'SPF', re: /^v=spf1(\s|$)/i },
];

export async function lookupTxtVerificationRecords(
  fetchText: FetchText,
  args: { domain: string; resolver?: 'google' | 'cloudflare' }
) {
  const domain = validateDomain(args.domain);
  const resolver = args.resolver ?? 'google';
  const { url, res } = await queryDoh(fetchText, domain, 'TXT', resolver);
  const records = (res.Answer ?? [])
    .filter((a) => a.type === 16)
    .map((a) => {
      const value = unquoteTxt(a.data);
      const match = VERIFICATION_PATTERNS.find((p) => p.re.test(value));
      return {
        category: match ? match.vendor : 'Other',
        ttl: a.TTL,
        value,
      };
    });
  const vendors = Array.from(new Set(records.map((r) => r.category).filter((c) => c !== 'Other')));
  return {
    summary: `Found ${records.length} TXT record(s) for ${domain}${vendors.length > 0 ? ` (detected: ${vendors.join(', ')})` : ''}.`,
    domain,
    resolver,
    detected_services: vendors,
    txt_records: records,
    source_url: url,
  };
}
