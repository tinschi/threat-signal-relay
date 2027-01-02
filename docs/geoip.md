# Optional source locations

The standalone app and log processor use local files. The map shows where a
database places source networks. Locations can reflect a VPN or hosting provider.
They cannot identify the operator or establish that a connection was harmful.
Source location and reputation never qualify a report.

## Get a City file

Use your own [MaxMind account](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/)
and accept the applicable [GeoLite terms](https://www.maxmind.com/en/geolite/eula).
No file is required for the synthetic demo.

- Download and extract **GeoLite2 City** in MMDB format from your account, or
  use an existing licensed GeoIP2 City file. Country, ASN, CSV and compressed archives
  cannot substitute for a City database.
- For a guided download run `python bin/geoip.py` from the project directory
  with Python 3.12 or newer. Enter the account ID and license key at the prompts.
  The helper contacts MaxMind and its signed download host. It replaces
  `local/GeoLite2-City.mmdb` on success. Run it in a private directory.
  The key stays out of command arguments, configuration files and the browser.
  Never paste it into a log or share it with the project.
- With the Docker image built, you can instead run `docker compose run --name tsr-city geoip`.
  Copy the file with `docker cp tsr-city:/var/lib/tsr/local/GeoLite2-City.mmdb ./local/`
  and remove the finished helper with `docker rm tsr-city`. The helper uses its own
  City volume, separate from the reporter state. Manage old copies on both hosts.
- Update regularly and remove old copies in line with the terms. For scheduled
  updates use [MaxMind GeoIP Update](https://dev.maxmind.com/geoip/updating-databases/).
  Reload the file or restart the log processor after replacement.

## Display and export

Open **Settings → GeoLite2 City → Choose City database**. Select the extracted file
(up to 192 MiB). The app recalculates imported records in memory. Removal clears
derived locations. A page reload discards both the file and local events. Demo
locations remain fictional even when a database is open.

**Overview** shows blocked records only. Click a country to highlight matching
cells, click it again to clear, and use the zoom buttons and drag to explore.
Keyboard controls are +, −, arrow keys and Home. The browser uses
[public domain Natural Earth boundaries](https://www.naturalearthdata.com/about/terms-of-use/).
No external tile service is needed.

Only known source coordinates count toward coverage. The map shows at most the
300 busiest three-character geohashes (approximately 1.4 degrees per side).
The ten leading countries are counted independently using the database's country
field. A source may have only a country. A cell can span a border.

Enable **Reports → Map and countries** to include the map. The Grafana
[Geomap](https://grafana.com/docs/grafana/latest/visualizations/panels-visualizations/visualizations/geomap/)
uses Grafana's own `public/maps/countries.geojson` and markers. An administrator
can override the base layer. Check your instance's tile policy before use.
The Standard and LCARS (Alpha) palettes apply to the exported maps.

```sh
node bin/tsr.js --demo --map --palette lcars > ../demo-map.json
node bin/tsr.js --firewall ufw --input ../firewall.log --mmdb local/GeoLite2-City.mmdb > ../map.json
node bin/tsr.js --firewall ufw --format jsonl --mmdb local/GeoLite2-City.mmdb < ../firewall.log > ../events.jsonl
node bin/tsr.js --format loki --map > ../live-map.json
```

For [live dashboards](grafana.md), only the producer needs the database.
`--mmdb` adds optional `geohash` and `tsr_country` fields to blocked JSONL
records. They are parsed at query time and should stay out of Loki stream labels.
Coarse regions and sparse events can still be sensitive. Restrict access.

Geolocation data by [MaxMind](https://www.maxmind.com) when a City file is loaded.
The reader follows the [MaxMind DB format](https://maxmind.github.io/MaxMind-DB/).
