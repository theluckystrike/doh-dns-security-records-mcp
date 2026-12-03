// Tool registry shared by the stdio and Cloudflare Worker entries.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  checkDnssecStatus,
  checkSpfDmarcEmailAuth,
  InputError,
  lookupMxMailServers,
  lookupTxtVerificationRecords,
  REPO,
  resolveDnsRecord,
} from './core.js';
import type { FetchText } from './types.js';

export const VERSION = '1.0.0';

export const META = {
  alias: 'doh-dns-security-records',
  metaDescription:
    'Live DNS-over-HTTPS (DoH) security and record inspection via Google Public DNS and Cloudflare for SPF, DMARC, DNSSEC, MX mail servers, and TXT verification over MCP.',
  intro:
    'Live DNS-over-HTTPS (DoH) DNS record resolution, SPF and DMARC email authentication auditing, dual-resolver DNSSEC validation, MX mail provider discovery, and TXT verification classification.',
};

export const TOOL_INFO = [
  {
    name: 'resolve_dns_record',
    blurb: 'Resolve any DNS record type (A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, DS, DNSKEY) via Google or Cloudflare DoH.',
  },
  {
    name: 'check_spf_dmarc_email_auth',
    blurb: 'Audit SPF, DMARC, and optional DKIM email authentication policies for a domain.',
  },
  {
    name: 'check_dnssec_status',
    blurb: 'Verify DNSSEC Authenticated Data (AD) flags, DS records, and DNSKEY presence across Google and Cloudflare.',
  },
  {
    name: 'lookup_mx_mail_servers',
    blurb: 'List priority-sorted MX mail servers for a domain and infer hosted email security providers.',
  },
  {
    name: 'lookup_txt_verification_records',
    blurb: 'Inspect all TXT records for a domain and classify SaaS ownership verification tokens.',
  },
];

const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;

function ok(data: Record<string, unknown> & { summary: string }) {
  return {
    content: [{ type: 'text' as const, text: `${data.summary}\n\n${JSON.stringify(data, null, 2)}` }],
    structuredContent: data,
  };
}

function fail(e: unknown) {
  const msg = e instanceof Error ? e.message : String(e);
  return {
    isError: true,
    content: [{ type: 'text' as const, text: `${e instanceof InputError ? 'Error' : 'Upstream DoH DNS error'}: ${msg}` }],
  };
}

const wrap = <A>(fn: (a: A) => Promise<Record<string, unknown> & { summary: string }>) => async (a: A) => {
  try {
    return ok(await fn(a));
  } catch (e) {
    return fail(e);
  }
};

export function createServer(fetchText: FetchText): McpServer {
  const server = new McpServer({ name: REPO, version: VERSION });

  server.registerTool(
    'resolve_dns_record',
    {
      title: 'Resolve DNS record over HTTPS (DoH)',
      description:
        'Query Google Public DNS or Cloudflare DoH for any standard DNS record type (A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV, DS, DNSKEY, HTTPS).',
      inputSchema: {
        domain: z.string().min(3).describe('Domain or hostname (e.g. "cloudflare.com").'),
        record_type: z.string().optional().describe('DNS record type (default "A"; e.g. "AAAA", "MX", "TXT", "CAA", "NS").'),
        resolver: z.enum(['google', 'cloudflare']).optional().describe('DoH resolver: "google" (default) or "cloudflare".'),
        dnssec: z.boolean().optional().describe('Request DNSSEC DO bit (default false).'),
      },
      annotations: { title: 'Resolve DNS record over HTTPS (DoH)', ...RO },
    },
    wrap((a: any) => resolveDnsRecord(fetchText, a))
  );

  server.registerTool(
    'check_spf_dmarc_email_auth',
    {
      title: 'Check SPF, DMARC, and DKIM email authentication',
      description:
        'Audit a domain for SPF (v=spf1), DMARC (_dmarc TXT policy, pct, rua), and optional DKIM selector records to evaluate spoofing protection.',
      inputSchema: {
        domain: z.string().min(3).describe('Root domain to audit (e.g. "stripe.com", "cloudflare.com").'),
        dkim_selector: z.string().optional().describe('Optional DKIM selector (e.g. "google", "selector1", "s1").'),
        resolver: z.enum(['google', 'cloudflare']).optional().describe('DoH resolver (default "google").'),
      },
      annotations: { title: 'Check SPF, DMARC, and DKIM email authentication', ...RO },
    },
    wrap((a: any) => checkSpfDmarcEmailAuth(fetchText, a))
  );

  server.registerTool(
    'check_dnssec_status',
    {
      title: 'Check dual-resolver DNSSEC status',
      description:
        'Compare DNSSEC Authenticated Data (AD) validation across both Google Public DNS and Cloudflare DoH alongside DS and DNSKEY counts.',
      inputSchema: {
        domain: z.string().min(3).describe('Domain to check for DNSSEC validation (e.g. "cloudflare.com").'),
      },
      annotations: { title: 'Check dual-resolver DNSSEC status', ...RO },
    },
    wrap((a: any) => checkDnssecStatus(fetchText, a))
  );

  server.registerTool(
    'lookup_mx_mail_servers',
    {
      title: 'Look up MX mail servers and email providers',
      description:
        'Retrieve priority-sorted MX records for a domain and identify common email providers (Google Workspace, Microsoft 365, Cloudflare, Proofpoint, Mimecast).',
      inputSchema: {
        domain: z.string().min(3).describe('Domain to inspect (e.g. "cloudflare.com").'),
        resolver: z.enum(['google', 'cloudflare']).optional().describe('DoH resolver (default "cloudflare").'),
      },
      annotations: { title: 'Look up MX mail servers and email providers', ...RO },
    },
    wrap((a: any) => lookupMxMailServers(fetchText, a))
  );

  server.registerTool(
    'lookup_txt_verification_records',
    {
      title: 'Inspect TXT records and SaaS domain verifications',
      description:
        'Fetch all TXT records for a domain and classify SaaS ownership verification strings (Google, Microsoft, Apple, Atlassian, Stripe, OpenAI, Zoom, SPF).',
      inputSchema: {
        domain: z.string().min(3).describe('Domain to inspect (e.g. "cloudflare.com").'),
        resolver: z.enum(['google', 'cloudflare']).optional().describe('DoH resolver (default "google").'),
      },
      annotations: { title: 'Inspect TXT records and SaaS domain verifications', ...RO },
    },
    wrap((a: any) => lookupTxtVerificationRecords(fetchText, a))
  );

  return server;
}
