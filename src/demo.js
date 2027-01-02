// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(function () {
  const core = typeof module !== 'undefined' ? require('./core.js') : globalThis.TSRCore;
  const geo = typeof module !== 'undefined' ? require('./geo.js') : globalThis.TSRGeo;

  // Fictional locations belong only to the built-in demo. Never infer them from imported documentation addresses.
  const points = [
    ['US', 41, -74], ['DE', 50, 9], ['NL', 52, 5], ['US', 38, -122], ['GB', 52, 0],
    ['SG', 1, 104], ['JP', 36, 140], ['US', 42, -88], ['DE', 53, 13], ['BR', -23, -46],
    ['CA', 44, -79], ['AU', -34, 151], ['FR', 49, 2], ['IN', 19, 73], ['KR', 37, 127],
    ['US', 30, -95], ['DE', 48, 12], ['SE', 59, 18], ['ES', 40, -4], ['PL', 52, 21],
    ['CA', 49, -123], ['IT', 45, 9], ['BR', -8, -35], ['IN', 13, 78], ['JP', 34, 135],
    ['GB', 56, -4], ['US', 34, -118], ['AU', -32, 116], ['MX', 19, -99], ['ZA', -26, 28],
    ['TH', 14, 101], ['CN', 40, 116], ['IE', 53, -6], ['AR', -35, -58], ['AT', 48, 16],
    ['US', 47, -122], ['TR', 41, 29], ['FI', 60, 25], ['NZ', -37, 175], ['KE', -1, 37],
    ['AE', 25, 55], ['ID', -6, 107], ['PH', 15, 121], ['CA', 51, -114], ['PT', 39, -9],
    ['NG', 6, 3], ['CO', 5, -74], ['EG', 30, 31], ['US', 26, -80], ['CN', 31, 121],
    ['CL', -33, -71], ['HK', 22, 114], ['PL', 50, 19], ['VN', 21, 106], ['IN', 28, 77],
    ['US', 39, -104], ['GR', 38, 24], ['AU', -27, 153], ['TW', 25, 121], ['RO', 44, 26]
  ].map(([country, lat, lon]) => ({ country, cell: geo.cellOf(lat, lon) }));

  function locate(events) {
    geo.enrich(events, { lookup(src) {
      const n = src.includes(':') ? parseInt(src.split(':').pop(), 16) : Number(src.split('.').pop());
      if (n % 17 === 0) return null;
      return points[n <= 60 ? n - 1 : (n * 7) % (n > 100 ? 6 : 24)];
    } });
  }

  // Documentation-only address ranges. Feed all four real parsers, never a fake summary.
  function example(type, time = Date.now(), index = 1, dport = 443, blocked = true, udp = false, v6 = false) {
    const stamp = new Date(time).toISOString();
    const src = v6 ? '2001:db8:1::' + index.toString(16) : '192.0.2.' + index;
    const dst = v6 ? '2001:db8:2::1' : '198.51.100.10';
    const sport = 49152 + index;
    const proto = udp ? 17 : 6;
    const word = udp ? 'udp' : 'tcp';
    if (type === 'fortigate') {
      return 'date=' + stamp.slice(0, 10) + ' time=' + stamp.slice(11, 19) + ' tz="+0000" type="traffic" subtype="forward"' +
        ' srcip=' + src + ' srcport=' + sport + ' srcintf="port1" dstip=' + dst + ' dstport=' + dport +
        ' proto=' + proto + ' action="' + (blocked ? 'deny' : 'accept') + '"';
    }
    if (type === 'ufw') {
      return stamp + ' kernel: [UFW ' + (blocked ? 'BLOCK' : 'ALLOW') + '] IN=eth0 OUT= SRC=' +
        src + ' DST=' + dst + ' PROTO=' + word.toUpperCase() + ' SPT=' + sport + ' DPT=' + dport;
    }
    const header = type === 'pfsense' ? '1,,,0,em0' : '2,,,0,vtnet0';
    const ip = v6 ? '6,0x0,0x0,64,' + word + ',' + proto : '4,0x0,,64,1,0,DF,' + proto + ',' + word;
    return stamp + ' filterlog: ' + header + ',match,' + (blocked ? 'block' : 'pass') + ',in,' +
      [ip, 60, src, dst, sport, dport, 0].join(',') + (udp ? '' : ',S,1,,1024,,');
  }

  function demo(now = Date.now()) {
    const end = Math.floor(now / 60000) * 60000;
    let seed = 124;
    function random() {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed / 4294967296;
    }
    const events = [];
    const types = Object.keys(core.TYPES);
    const ports = [443, 443, 443, 443, 443, 22, 22, 22, 22, 80, 80, 80, 53, 53, 3389, 3389, 8080, 123, 25];
    for (let m = 0; m < 60; m++) {
      const peak = [11, 27, 38, 48].reduce((sum, i) => sum + Math.max(0, 1 - Math.abs(m - i) / 4), 0);
      const n = Math.round(15 + 9 * Math.sin(m / 3) + random() * 15 + peak * (m > 42 ? 65 : 32));
      for (let j = 0; j < n; j++) {
        const type = types[Math.floor(random() * 4)];
        const when = end - (60 - m) * 60000 + Math.floor(random() * 60000);
        const port = ports[Math.floor(random() * ports.length)];
        const line = example(type, when, 1 + Math.floor(random() * 136), port,
          random() < 0.48 + peak * 0.39, port === 53 || port === 123 || (port === 443 && random() < 0.2), random() < 0.12);
        events.push(core.parse(line, { type, name: core.TYPES[type], offset: '+00:00' }, end));
      }
    }
    locate(events);
    return events.sort((a, b) => b.time - a.time);
  }

  if (typeof module !== 'undefined') module.exports = { demo, example, locate };
  else globalThis.TSRDemo = { demo, example, locate };
})();
