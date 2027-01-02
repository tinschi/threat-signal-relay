// SPDX-License-Identifier: AGPL-3.0-only
// Shared by the file-based browser app and the optional Node CLI.
'use strict';
(function () {
  const VERSION = '0.17';
  const MAX_BYTES = 5 * 1024 * 1024;
  const MAX_LINES = 50000;
  const MAX_LINE = 8192;
  const TYPES = Object.freeze({
    pfsense: 'pfSense',
    opnsense: 'OPNsense',
    fortigate: 'FortiGate',
    ufw: 'Linux UFW'
  });
  const ACTIONS = ['Blocked', 'Allowed', 'Observed'];
  const MONTHS = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
  const NUMBERS = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' };

  class Invalid extends Error {}
  function requireField(condition, reason = 'Invalid fields') {
    if (!condition) throw new Invalid(reason);
  }

  function offsetMinutes(text) {
    if (text === 'Z') return 0;
    const match = /^([+-])(\d{2}):?(\d{2})$/.exec(text);
    requireField(match && +match[3] < 60 && (+match[2] * 60 + +match[3]) <= 840, 'Invalid UTC offset');
    return (match[1] === '-' ? -1 : 1) * (+match[2] * 60 + +match[3]);
  }

  function profile(input) {
    requireField(input && Object.hasOwn(TYPES, input.type) && typeof input.type === 'string', 'Choose a firewall type.');
    const name = typeof input.name === 'string' ? input.name.trim() : '';
    requireField(/^[a-zA-Z0-9][a-zA-Z0-9 ._()-]{0,31}$/.test(name),
      'Use 1–32 letters, numbers, spaces or . _ ( ) - for the profile name.');
    const offset = input.offset ?? '+00:00';
    requireField(typeof offset === 'string', 'Invalid UTC offset');
    offsetMinutes(offset);
    return { name, type: input.type, offset };
  }

  function address(value) {
    requireField(typeof value === 'string' && value.length <= 45, 'Invalid address');
    if (value.includes(':')) {
      requireField(/^[a-fA-F0-9:.]+$/.test(value), 'Invalid address');
      // URL normalizes a literal in memory. It never opens a connection.
      try { return new URL('http://[' + value + ']/').hostname.slice(1, -1); }
      catch { throw new Invalid('Invalid address'); }
    }
    const parts = value.split('.');
    requireField(parts.length === 4 && parts.every(p => /^(0|[1-9]\d{0,2})$/.test(p) && +p <= 255), 'Invalid address');
    return value;
  }

  function port(value) {
    requireField(/^\d{1,5}$/.test(value) && +value <= 65535, 'Invalid port');
    return +value;
  }

  function numericProtocol(value) {
    requireField(/^\d{1,3}$/.test(value) && +value <= 255, 'Invalid protocol');
    return NUMBERS[+value] || 'Other';
  }

  function clock(year, month, day, hour, minute, second, ms, offset) {
    const wall = Date.UTC(year, month, day, hour, minute, second, ms);
    const date = new Date(wall);
    requireField(year >= 1970 && year < 10000 && date.getUTCFullYear() === year &&
      date.getUTCMonth() === month && date.getUTCDate() === day && hour < 24 &&
      minute < 60 && second < 60, 'Invalid time');
    return wall - offset * 60000;
  }

  function parseTime(prefix, offset, reference, fileDate) {
    const text = prefix.replace(/^<\d{1,3}>(?:1\s+)?\s*/, '');
    const iso = /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:?\d\d)?(?=\s|$)/.exec(text);
    if (iso) {
      return {
        time: clock(+iso[1], +iso[2] - 1, +iso[3], +iso[4], +iso[5], +iso[6],
          +(iso[7] || '').padEnd(3, '0').slice(0, 3), offsetMinutes(iso[8] || offset)),
        timing: iso[8] ? 'explicit' : 'offset'
      };
    }
    const bsd = /^([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d)(?=\s|$)/.exec(text);
    if (bsd) {
      const zone = offsetMinutes(offset);
      const year = new Date(fileDate + zone * 60000).getUTCFullYear();
      const parts = [MONTHS.indexOf(bsd[1]), +bsd[2], +bsd[3], +bsd[4], +bsd[5], 0, zone];
      // A BSD header omits the year. Prefer the most recent date, allowing one day of skew.
      const candidate = Date.UTC(year, ...parts.slice(0, 6)) - zone * 60000;
      return { time: clock(candidate > fileDate + 86400000 ? year - 1 : year, ...parts), timing: 'year' };
    }
    requireField(!/^(?:\d{4}-|[A-Za-z]{3}\s+\d{1,2}\s+\d+:)/.test(text), 'Invalid time');
    return { time: reference, timing: 'import' };
  }

  function filterlog(line) {
    const header = /(?:^|\s)filterlog(?:\[\d+\])?(?::\s*|\s+(?:\d+|-)\s+\S+\s+(?:-|\[[^\]]*\])\s+)/.exec(line);
    const body = header ? line.slice(header.index + header[0].length) : line;
    requireField(/^\d+,/.test(body), 'Wrong format');
    const f = body.split(',');
    const version = f[8];
    requireField(version === '4' || version === '6', 'Invalid IP version');
    requireField(f[6] === 'pass' || f[6] === 'block', 'Unknown action');
    requireField(f[7] === 'in' || f[7] === 'out', 'Invalid direction');
    const ipv4 = version === '4';
    const protocol = numericProtocol(f[ipv4 ? 15 : 13]);
    const protoText = (f[ipv4 ? 16 : 12] || '').toUpperCase();
    if (protocol === 'UDP' || protocol === 'TCP') requireField(protocol === protoText, 'Invalid protocol');
    const pos = ipv4 ? 18 : 15;
    requireField(f.length >= pos + 2 && /^\d+$/.test(f[pos - 1]), 'Truncated record');
    return {
      prefix: header ? line.slice(0, header.index) : '',
      action: f[6] === 'block' ? 'Blocked' : 'Allowed',
      protocol, iface: f[4], direction: f[7], version: +version,
      src: f[pos], dst: f[pos + 1], sport: f[pos + 2], dport: f[pos + 3]
    };
  }

  // Parse key/value fields without searching for field names inside quoted messages.
  function fields(text, wanted) {
    const values = Object.create(null);
    const token = /([a-zA-Z][\w.-]*)=(?:"((?:[^"\\]|\\.)*)"|([^\s"]*))(?=\s|$)/y;
    let i = 0;
    while (i < text.length) {
      if (/\s/.test(text[i])) { i++; continue; }
      token.lastIndex = i;
      const match = token.exec(text);
      if (!match) {
        const word = /^[a-zA-Z0-9_-]+(?=\s|$)/.exec(text.slice(i));
        requireField(word, 'Malformed field');
        i += word[0].length;
        continue;
      }
      // UFW prints LEN for both the IP and UDP headers. Only selected fields must be unique.
      if (wanted.includes(match[1])) {
        requireField(!Object.hasOwn(values, match[1]), 'Duplicate field');
        values[match[1]] = match[2] ?? match[3];
      }
      i = token.lastIndex;
    }
    return values;
  }

  function fortigate(line) {
    const cleaned = line.replace(/^<\d{1,3}>/, '');
    const start = cleaned.search(/\b(?:date|eventtime|logid|type|devname)=/);
    requireField(start >= 0, 'Wrong format');
    const f = fields(cleaned.slice(start), ['type', 'date', 'time', 'tz', 'eventtime', 'action',
      'proto', 'srcip', 'dstip', 'srcintf', 'srcport', 'dstport']);
    requireField(f.type === 'traffic' && f.action, 'Not a traffic log');
    let prefix = cleaned.slice(0, start);
    if (f.date !== undefined || f.time !== undefined) {
      requireField(/^\d{4}-\d\d-\d\d$/.test(f.date) && /^\d\d:\d\d:\d\d$/.test(f.time), 'Invalid time');
      if (f.tz !== undefined) offsetMinutes(f.tz);
      prefix = f.date + 'T' + f.time + (f.tz || '');
    }
    let epoch;
    if (f.eventtime !== undefined) {
      requireField(/^\d{10}(?:\d{3}){0,3}$/.test(f.eventtime), 'Invalid time');
      epoch = Number(f.eventtime.padEnd(13, '0').slice(0, 13));
    }
    const action = ['deny', 'blocked', 'block', 'ip-conn-block'].includes(f.action) ? 'Blocked' :
      f.action === 'accept' ? 'Allowed' : 'Observed';
    return { prefix, epoch, action, protocol: numericProtocol(f.proto),
      iface: f.srcintf, direction: 'unknown', src: f.srcip, dst: f.dstip, sport: f.srcport, dport: f.dstport };
  }

  function ufw(line) {
    const header = /\[UFW (BLOCK|REJECT|ALLOW|AUDIT|LIMIT|LIMIT BLOCK)\]\s+/.exec(line);
    requireField(header, 'Wrong format');
    const f = fields(line.slice(header.index + header[0].length), ['IN', 'OUT', 'PROTO', 'SRC', 'DST', 'SPT', 'DPT']);
    requireField(f.IN || f.OUT, 'Missing interface');
    requireField(f.PROTO && /^[A-Z0-9-]+$/i.test(f.PROTO), 'Invalid protocol');
    const protocol = ['TCP', 'UDP', 'ICMP'].includes(f.PROTO) ? f.PROTO :
      ['ICMPv6', 'ICMPV6', 'IPv6-ICMP'].includes(f.PROTO) ? 'ICMPv6' :
        /^\d+$/.test(f.PROTO) ? numericProtocol(f.PROTO) : 'Other';
    const action = ['BLOCK', 'REJECT', 'LIMIT BLOCK'].includes(header[1]) ? 'Blocked' :
      header[1] === 'ALLOW' ? 'Allowed' : 'Observed';
    return { prefix: line.slice(0, header.index), action, protocol,
      iface: f.IN || f.OUT, direction: f.IN && f.OUT ? 'forward' : f.IN ? 'in' : 'out',
      src: f.SRC, dst: f.DST, sport: f.SPT, dport: f.DPT };
  }

  const parsers = { pfsense: filterlog, opnsense: filterlog, ufw, fortigate };

  function parse(line, source, reference = Date.now(), fileDate = reference) {
    requireField(line.length <= MAX_LINE, 'Line too long');
    requireField(!/[\x00-\x08\x0b-\x1f\x7f\ufffd]/.test(line), 'Invalid characters');
    requireField(Object.hasOwn(parsers, source.type), 'Unknown firewall');
    const raw = parsers[source.type](line.trim());
    const src = address(raw.src);
    const dst = address(raw.dst);
    const version = src.includes(':') ? 6 : 4;
    requireField((dst.includes(':') ? 6 : 4) === version && (!raw.version || raw.version === version), 'IP version mismatch');
    requireField(raw.iface && /^[\w.+:/@ -]{1,48}$/.test(raw.iface), 'Invalid interface');
    const ports = raw.protocol === 'TCP' || raw.protocol === 'UDP';
    const when = raw.epoch === undefined ? parseTime(raw.prefix, source.offset, reference, fileDate) :
      { time: raw.epoch, timing: 'explicit' };
    requireField(Number.isSafeInteger(when.time) && when.time >= 0 && when.time < 253402300800000, 'Invalid time');
    return { ...when, type: source.type, name: source.name, action: raw.action,
      direction: raw.direction, iface: raw.iface, protocol: raw.protocol,
      src, dst, version, sport: ports ? port(raw.sport) : null, dport: ports ? port(raw.dport) : null };
  }

  function read(text, input, reference = Date.now(), fileDate = reference) {
    const source = profile(input);
    requireField(typeof text === 'string' && new TextEncoder().encode(text).length <= MAX_BYTES, 'Maximum import size is 5 MiB.');
    const events = [];
    const errors = {};
    let lines = 0;
    let rejected = 0;
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      requireField(++lines <= MAX_LINES, 'Maximum import size is 50,000 non-empty lines.');
      try { events.push(parse(line, source, reference, fileDate)); }
      catch (e) {
        if (!(e instanceof Invalid)) throw e;
        errors[e.message] = (errors[e.message] || 0) + 1;
        rejected++;
      }
    }
    return { events, errors, rejected, lines };
  }

  // Structural boundary: these are observations. No attribution, WAN proof, or reporting.
  const api = Object.freeze({ VERSION, MAX_BYTES, MAX_LINES, MAX_LINE, TYPES, ACTIONS, Invalid, profile, parse, read });
  if (typeof module !== 'undefined') module.exports = api;
  else globalThis.TSRCore = api;
})();
