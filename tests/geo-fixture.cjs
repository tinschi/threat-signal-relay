// SPDX-License-Identifier: AGPL-3.0-only
// One synthetic binary search node. The zero branch points to the City record.
'use strict';
const text = s => Buffer.concat([Buffer.from([64 + s.length]), Buffer.from(s)]);
const pack = (...items) => Buffer.concat(items.map(v => typeof v === 'string' ? text(v) : Buffer.from(v)));
const coord = n => { const b = Buffer.alloc(9); b[0] = 104; b.writeDoubleBE(n, 1); return b; };
function fixture(bits = 28, version = 6, lat = 52.51, lon = 13.41) {
  const tree = Buffer.alloc(bits / 4);
  tree[2] = 17;
  tree[tree.length - 1] = 1;
  if (bits === 32) { tree[2] = 0; tree[3] = 17; }
  const record = pack([226], 'country', [225], 'iso_code', 'DE', 'location', [226],
    'latitude', coord(lat), 'longitude', coord(lon));
  return pack(tree, Buffer.alloc(16), record, [171, 205, 239], Buffer.from('MaxMind.com'),
    [230], 'database_type', 'GeoLite2-City', 'binary_format_major_version', [161, 2],
    'ip_version', [161, version], 'node_count', [193, 1], 'record_size', [161, bits],
    'build_epoch', [4, 2, 103, 1, 2, 3]);
}
module.exports = { fixture };
