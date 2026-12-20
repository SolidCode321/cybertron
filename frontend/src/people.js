// Turns technical addresses into words a non-technical person understands.
// Inputs: GET /agents (each with `ips`) and GET /console-info (`public_ips`). Both may be
// missing on older consoles, so every lookup degrades gracefully.
import { copy } from './copy.js';

// ---------------------------------------------------------------- untrusted text (CT2-02/CT3-02)
// Device names, hostnames and website names come from devices, not from us. Control, format and
// line-separator characters could reorder, break or invisibly change what is shown (e.g. a
// device posing as "your CyberTron server", or two names that look identical); the console
// already refuses/strips them, this is defence in depth. Same set as the API: Unicode
// categories Cc (C0/C1), Cf (bidi controls, zero-width space/joiners, word joiner, BOM, tags),
// Zl (U+2028) and Zp (U+2029). A ZERO WIDTH JOINER between two emoji (family / profession
// emoji) is kept; anywhere else it is removed.
const EMOJI_BEFORE_ZWJ = String.raw`[\p{So}\u{1F3FB}-\u{1F3FF}\u{FE0F}]`;
const UNSAFE_CHARS = new RegExp(
  String.raw`(?!(?<=${EMOJI_BEFORE_ZWJ})\u200D(?=\p{So}))[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]`,
  'gu',
);

/** NFC-normalise and strip unsafe characters from a device-supplied string (null stays null). */
export function cleanText(value) {
  if (value == null) return value;
  return String(value).normalize('NFC').replace(UNSAFE_CHARS, '');
}

/** An agent from GET /agents with every display string cleaned. */
export function cleanAgent(agent) {
  if (!agent) return agent;
  return {
    ...agent,
    name: cleanText(agent.name),
    hostname: cleanText(agent.hostname),
    os: cleanText(agent.os),
    agent_version: cleanText(agent.agent_version),
  };
}

/** A flow from GET /flows with device-reported names cleaned. */
export function cleanFlow(flow) {
  if (!flow) return flow;
  return {
    ...flow,
    server_name: cleanText(flow.server_name),
    resolved_host: cleanText(flow.resolved_host),
    application: cleanText(flow.application),
  };
}

// ---------------------------------------------------------------- address classification
function v4ToInt(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function inV4(n, base, bits) {
  const b = v4ToInt(base);
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return ((n & mask) >>> 0) === ((b & mask) >>> 0);
}

/** Normalise an address for comparison (lower-case, strip IPv4-mapped IPv6 prefix). */
export function normIp(ip) {
  if (!ip) return '';
  let s = String(ip).trim().toLowerCase();
  if (s.startsWith('::ffff:') && s.includes('.')) s = s.slice(7);
  return s;
}

/** True for RFC1918 / unique-local / link-local / loopback addresses. */
export function isPrivateIp(ip) {
  const s = normIp(ip);
  const n = v4ToInt(s);
  if (n != null) {
    return (
      inV4(n, '10.0.0.0', 8) ||
      inV4(n, '172.16.0.0', 12) ||
      inV4(n, '192.168.0.0', 16) ||
      inV4(n, '169.254.0.0', 16) ||
      inV4(n, '127.0.0.0', 8)
    );
  }
  if (s.includes(':')) {
    return /^f[cd]/.test(s) || /^fe[89ab]/.test(s) || s === '::1';
  }
  return false;
}

// ---------------------------------------------------------------- directory
/**
 * Build a lookup from the user's agents and the console's own addresses.
 * `resolve(ip, agentId?)` returns `{kind, name, ip, agent?}` where kind is one of
 * own | server | lan | outside | unknown. When several devices report the same private
 * address (different homes behind NAT), the agent that reported the flow wins.
 */
export function buildDirectory(agents = [], consoleInfo = null) {
  const all = (agents || []).map(cleanAgent);
  const active = all.filter((a) => !a.revoked_at);
  const byId = new Map(all.map((a) => [a.id, a]));
  const byIp = new Map();
  for (const a of active) {
    for (const ip of a.ips || []) {
      const k = normIp(ip);
      if (!byIp.has(k)) byIp.set(k, []);
      byIp.get(k).push(a);
    }
  }
  const serverIps = new Set((consoleInfo?.public_ips || []).map(normIp));

  function resolve(ip, agentId) {
    const k = normIp(ip);
    if (!k) return { kind: 'unknown', name: copy.people.unknownAddress, ip: ip || '' };
    // The server label comes only from GET /console-info and wins over any address a device
    // claims, so a device can neither pose as the server nor hide it (CT2-02).
    if (serverIps.has(k)) return { kind: 'server', name: copy.people.server, ip: k };
    const owners = byIp.get(k);
    if (owners && owners.length) {
      const agent = owners.find((a) => a.id === agentId) || owners[0];
      return { kind: 'own', name: agent.name || copy.people.unknownDevice, ip: k, agent };
    }
    if (isPrivateIp(k)) return { kind: 'lan', name: copy.people.lanDevice, ip: k };
    return { kind: 'outside', name: copy.people.outside, ip: k };
  }

  function agentName(id) {
    return byId.get(id)?.name || copy.people.unknownDevice;
  }

  return { resolve, agentName, agent: (id) => byId.get(id), serverIps, activeAgents: active };
}

// ---------------------------------------------------------------- device type
/** Guess an icon for a device from its name, hostname and OS string. */
export function deviceIcon(agent) {
  const s = `${agent?.name || ''} ${agent?.hostname || ''} ${agent?.os || ''}`.toLowerCase();
  if (/raspberry|\brpi\b|\bpi\b|arm(v|64)|aarch64/.test(s)) return 'chip';
  if (/router|openwrt|gateway|ubiquiti|mikrotik/.test(s)) return 'router';
  if (/\btv\b|television|chromecast|roku|firetv|shield/.test(s)) return 'tv';
  if (/phone|android|iphone|ios\b|pixel|galaxy/.test(s)) return 'phone';
  if (/server|nas|synology|truenas|vps|ec2|cloud|proxmox/.test(s)) return 'server';
  if (/desktop|tower|\bpc\b|workstation|imac/.test(s)) return 'desktop';
  return 'laptop';
}
