// SPDX-License-Identifier: AGPL-3.0-only
// Local City lookups for the browser and CLI. https://maxmind.github.io/MaxMind-DB/
'use strict';
(function () {
  const { Invalid } = typeof module !== 'undefined' ? require('./core.js') : globalThis.TSRCore;
  const MAX_BYTES = 192 * 1024 * 1024;
  const alphabet = '0123456789bcdefghjkmnpqrstuvwxyz';
  const names = new Intl.DisplayNames(['en'], { type: 'region' });
  const countryName = code => names.of(code) || code;
  const validCountry = code => typeof code === 'string' && /^[A-Z]{2}$/.test(code) && code !== 'ZZ';
  const validCell = cell => typeof cell === 'string' && /^[0-9bcdefghjkmnpqrstuvwxyz]{3}$/.test(cell);

  // Fifteen alternating longitude/latitude bits. Discard the original coordinates.
  function cellOf(lat, lon) {
    if (!Number.isFinite(lat) || Math.abs(lat) > 90 || !Number.isFinite(lon) || Math.abs(lon) > 180) return null;
    const x = Math.min(255, Math.floor((lon + 180) * 256 / 360));
    const y = Math.min(127, Math.floor((lat + 90) * 128 / 180));
    let bits = 0;
    for (let i = 7; i >= 0; i--) {
      bits = bits * 2 + ((x >> i) & 1);
      if (i) bits = bits * 2 + ((y >> (i - 1)) & 1);
    }
    return alphabet[bits >> 10] + alphabet[(bits >> 5) & 31] + alphabet[bits & 31];
  }

  function center(cell) {
    if (!validCell(cell)) throw new Invalid('Invalid map cell.');
    let bits = 0, x = 0, y = 0;
    for (const c of cell) bits = bits * 32 + alphabet.indexOf(c);
    for (let i = 14; i >= 0; i--) {
      if (i % 2) y = y * 2 + ((bits >> i) & 1);
      else x = x * 2 + ((bits >> i) & 1);
    }
    return { lat: (y + 0.5) * 180 / 128 - 90, lon: (x + 0.5) * 360 / 256 - 180 };
  }

  // Input is a canonical source from core.parse. Skip local and special-use ranges.
  function sourceBytes(src) {
    if (!src.includes(':')) {
      const ip = src.split('.').map(Number);
      const [a, b, c] = ip;
      if (ip.length !== 4 || ip.some(n => !Number.isInteger(n) || n < 0 || n > 255) ||
          a === 0 || a === 10 || a === 127 || a >= 224 ||
          (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254) ||
          (a === 172 && b >= 16 && b < 32) ||
          (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) ||
          (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
          (a === 203 && b === 0 && c === 113)) return null;
      return ip;
    }
    if (!/^[23][0-9a-f]{3}:/.test(src)) return null;
    const [start, end] = src.split('::');
    const left = start.split(':'), right = end ? end.split(':') : [];
    const pad = 8 - left.length - right.length;
    if (pad < 0 || (end === undefined && pad)) return null;
    const words = [...left, ...Array(pad).fill('0'), ...right].map(word => parseInt(word, 16));
    const [a, b] = words;
    if ((a === 0x2001 && (b < 0x200 || b === 0xdb8)) || a === 0x2002 ||
        (a === 0x3fff && b < 0x1000)) return null;
    return words.flatMap(n => [n >> 8, n & 255]);
  }

  function check(ok) {
    if (!ok) throw new Invalid('Invalid or unsupported City database. Choose an extracted GeoLite2-City.mmdb file.');
  }

  function open(bytes) {
    check(bytes instanceof Uint8Array && bytes.length <= MAX_BYTES);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const marker = [171, 205, 239, ...new TextEncoder().encode('MaxMind.com')];
    const lower = Math.max(0, bytes.length - 131072);
    let stop = bytes.length - marker.length;
    while (stop >= lower && (bytes[stop] !== 171 || !marker.every((v, i) => v === bytes[stop + i]))) stop--;
    check(stop >= lower);
    const decoder = new TextDecoder('utf-8', { fatal: true });
    const uint = (pos, len) => {
      let n = 0;
      for (let i = 0; i < len; i++) n = n * 256 + bytes[pos + i];
      return n;
    };

    // Pointers are relative to their own section. Bound the total work for each record,
    // including indirect references. Never expand translated city, postal or ISP data.
    function read(pos, base, limit, keys) {
      let budget = 2048;
      function take(n) {
        const start = pos;
        pos += n;
        check(start >= base && pos <= limit);
        return start;
      }
      const num = n => uint(take(n), n);
      function value(want, depth) {
        check(--budget > 0 && depth <= 24);
        const control = num(1);
        const type = (control >> 5) || (7 + num(1));
        let n = control & 31;
        if (type === 1) {
          const width = 1 + (n >> 3);
          const high = width === 4 ? 0 : (n & 7) * (256 ** width);
          const target = base + high + num(width) + [0, 0, 2048, 526336, 0][width];
          check(target < limit);
          if (!want) return;
          const resume = pos;
          pos = target;
          const result = value(true, depth + 1);
          pos = resume;
          return result;
        }
        if (n >= 29) n = [29, 285, 65821][n - 29] + num(n - 28);
        if (type === 7) {
          const obj = want ? Object.create(null) : null;
          for (let i = 0; i < n; i++) {
            const key = value(want, depth + 1);
            const keep = want && keys.has(key);
            const v = value(keep, depth + 1);
            if (keep) obj[key] = v;
          }
          return obj;
        }
        if (type === 11) {
          for (let i = 0; i < n; i++) value(false, depth + 1);
          return;
        }
        if (type === 14) { check(n < 2); return; }
        const start = take(n);
        if (!want) return;
        if (type === 2) {
          check(n <= 256);
          try { return decoder.decode(bytes.subarray(start, pos)); } catch { check(false); }
        }
        if (type === 3 && n === 8) return view.getFloat64(start);
        if (type === 15 && n === 4) return view.getFloat32(start);
        if ((type === 5 || type === 6 || type === 9) && n <= 8) return uint(start, n);
        check(false);
      }
      return value(true, 0);
    }

    const meta = stop + marker.length;
    const m = read(meta, meta, bytes.length, new Set(['database_type', 'binary_format_major_version',
      'ip_version', 'node_count', 'record_size', 'build_epoch']));
    check(m?.binary_format_major_version === 2 && ['GeoLite2-City', 'GeoIP2-City'].includes(m.database_type));
    const { ip_version: version, node_count: nodes, record_size: bits, build_epoch: built } = m;
    check((version === 4 || version === 6) && [24, 28, 32].includes(bits) && Number.isSafeInteger(nodes) && nodes > 0);
    check(Number.isSafeInteger(built) && built > 0 && built < 1e11);
    const stride = bits / 4, tree = nodes * stride, base = tree + 16;
    check(base < stop && bytes.subarray(tree, base).every(b => b === 0));
    const fields = new Set(['country', 'iso_code', 'location', 'latitude', 'longitude']);

    function child(node, side) {
      const start = stride * node;
      if (bits !== 28) return uint(start + side * stride / 2, stride / 2);
      const middle = bytes[start + 3];
      return (side ? middle & 15 : middle >> 4) * 16777216 + uint(start + 4 * side, 3);
    }
    let v4 = 0;
    if (version === 6) for (let i = 0; i < 96 && v4 < nodes; i++) v4 = child(v4, 0);

    function lookup(src) {
      const ip = sourceBytes(src);
      if (!ip || (version === 4 && ip.length === 16)) return null;
      let node = ip.length === 4 ? v4 : 0;
      for (let i = 0; i < ip.length * 8 && node < nodes; i++) {
        node = child(node, (ip[i >> 3] >> (7 - (i & 7))) & 1);
      }
      if (node === nodes) return null;
      check(node >= nodes + 16);
      const item = read(tree + node - nodes, base, stop, fields);
      const country = item?.country?.iso_code;
      const cell = cellOf(item?.location?.latitude, item?.location?.longitude);
      if (!cell && !validCountry(country)) return null;
      return { cell, country: validCountry(country) ? country : null };
    }
    return { edition: m.database_type, built: new Date(built * 1000).toISOString().slice(0, 10), lookup };
  }

  // Reuse a result within one import. Do not retain source keys after the import.
  function enrich(events, db) {
    const cache = new Map();
    const results = events.map(e => {
      if (!db || e.action !== 'Blocked') return null;
      if (!cache.has(e.src)) cache.set(e.src, db.lookup(e.src));
      return cache.get(e.src);
    });
    events.forEach((e, i) => {
      if (results[i]) e.geo = results[i];
      else delete e.geo;
    });
  }

  const api = { MAX_BYTES, open, countryName, validCountry, validCell, cellOf, center, enrich };
  if (typeof module !== 'undefined') module.exports = api;
  else globalThis.TSRGeo = api;
})();
