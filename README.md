# Ringu
Ring device detection tool — v1.3.0

![Alt_text](images/Screenshot_20261126_125358_Termux.jpg)

Requirements:
* Ensure that the latest version of python is installed in your terminal (python 3.9+)
* `scapy` for Wi-Fi scanning (can be installed from requirements.txt)
* A wireless adapter that supports monitor mode for Wi-Fi scanning, already switched into monitor mode (ex: `sudo airmon-ng start wlan0`)
* `iw` installed (used for channel detection and hopping — ships by default on Kali)
* Root privileges for Wi-Fi packet capture
* A Linux OS or VM (the current version of Ringu isn't supported on Windows or macOS)
* Optional: internet access *before* scanning starts, if you want Ringu to look up your approximate location from your IP (see "Location estimation" below)

Installation & setup

````bash
git clone https://github.com/RavenTheBird789/Ringu
cd Ringu
python3 -m venv env
source env/bin/activate
pip install -r requirements.txt
````

To run

````bash
sudo python3 ringu.py --wifi-iface <your_interface_name>
````

Options

````bash
-h, --help         Show this help message and exit
-d, --duration     Scan time in seconds (default: 30)
--wifi-iface       Wi-Fi interface already in monitor mode (ex: wlan0mon) (required)
-o, --output       Export results to a CSV file
--no-hop           Disable channel hopping and stay on the adapter's current channel
--hop-interval     Seconds spent on each channel while hopping (default: 0.5)
--channels         Comma-separated list of channels to hop (ex: 1,6,11). Overrides auto-detection
````

Location estimation options

````bash
--lat              Your latitude (ex: from your devices GPS). Overrides the IP lookup
--lon              Your longitude. Must be given together with --lat
--no-location      Skip the IP geolocation lookup
--bearing          Compass bearing in degrees (0 = N, 90 = E) toward the strongest signal
--survey N         Scan from N spots (3 or more) and trilaterate the device's position
--tx-power         Expected RSSI at 1 m in dBm, used by the distance model (default: -40)
--path-loss        Path-loss exponent: ~2 in open air, 2.7-3.5 indoors (default: 2.7)
````

Examples:

````bash
# 20 second scan with CSV export
sudo python3 ringu.py --wifi-iface wlan0mon -d 20 -o scan.csv

# Scan using only specific channels instead of auto-detected ones
sudo python3 ringu.py --wifi-iface wlan0mon --channels 1,6,11 -d 20

# Scan without channel hopping (stays on whatever channel the adapter is currently set to)
sudo python3 ringu.py --wifi-iface wlan0mon --no-hop -d 20

# Estimate a device's position using your GPS coordinates and the direction of the strongest signal
sudo python3 ringu.py --wifi-iface wlan0mon --lat 35.80 --lon -78.30 --bearing 90

# Scan from 3 spots and trilaterate the device's position (prompts you for each new spot)
sudo python3 ringu.py --wifi-iface wlan0mon --lat 35.80 --lon -78.30 --survey 3 -d 20 -o scan.csv
````

How detection works:

Ringu checks for Ring devices in two ways:
* **AP mode** — catches a Ring device while it's broadcasting its own network, which typically only happens briefly during initial setup/pairing (e.g. an SSID like `Ring-XXXXXX`)
* **Connected client mode** — catches a Ring device already joined to a home Wi-Fi network, by passively reading its MAC address out of the (unencrypted) 802.11 header of data frames it sends/receives. This works even under WPA2, since Wi-Fi encryption only covers the frame payload, not the MAC header

Both methods match against a hardcoded list of known Ring MAC OUIs (manufacturer prefixes). A device is flagged if either its MAC OUI matches the list, or (AP mode only) its broadcast SSID contains "Ring".

By default, Ringu channel-hops across every channel your adapter supports, auto-detected via `iw` at startup. This is to compensate for the fact that a WiFi scan on a single fixed channel will miss any device broadcasting on a different one, regardless of distance or signal strength.

Location estimation:

Ringu can estimate roughly where a detected device is relative to you, using signal strength (RSSI) and your own coordinates.

1. **Your position** — taken from `--lat`/`--lon` if given. Otherwise Ringu looks up your approximate location from your public IP (via ipapi.co) and prints a Google Maps link for it. This lookup sends your public IP to that third-party service; use `--no-location` to skip it. Because the lookup needs internet and a monitor-mode adapter usually has none, it runs *before* the scan starts and falls back to distance-only output if it fails
2. **Distance** — every frame the device itself transmits is sampled for signal strength. The median RSSI is converted to a distance with a log-distance path-loss model: `d = 10 ^ ((tx_power - rssi) / (10 * n))`, where `tx_power` is the RSSI at 1 m (`--tx-power`) and `n` is the path-loss exponent (`--path-loss`)
3. **Direction** — a single antenna can only measure range, not direction, so one scan places the device somewhere on a circle around you. There are two ways to narrow it down:
   * `--bearing` — supply the compass direction where the signal is strongest and Ringu offsets your position by the estimated distance along that bearing, giving a lat/lon and a Google Maps link
   * `--survey N` — Ringu scans from N spots (at least 3). The first spot is the origin; before each later scan you enter your offset from the start in meters as `east,north` (ex: `12,-8`). Ringu then trilaterates each device from the distance estimates using a least-squares fit and reports the result along with a fit error. Spread the spots out (10 m or more apart) in a triangle rather than a straight line, since collinear spots can't be solved

Accuracy expectations:
* IP geolocation is typically city-level (kilometers off). The device's lat/lon is only as accurate as your starting position, so use `--lat`/`--lon` from a GPS source for anything meaningful
* RSSI-based distance is rough. Walls, antenna orientation, multipath and differing transmit power can easily throw it off by 50% or more. Calibrate `--tx-power` by measuring the RSSI of a known device at 1 m, and raise `--path-loss` for cluttered or walled environments
* Treat the output as an approximate search area, not a precise address

Notes:
* You must pass `--wifi-iface` for Ringu to run
* The interface must already be in monitor mode, the script does not switch it for you
* The Wi-Fi scan is passive and never transmits (the optional IP lookup is a normal network request made by your host, not by the monitor-mode adapter)
* Ringu auto-detects which channels your adapter supports via `iw` and hops across all of them by default. If auto-detection fails, it falls back to channels 1, 6, and 11 (the standard non-overlapping 2.4GHz channels) and prints a warning
* Use `--channels` to manually restrict scanning to specific channels (useful if you already know the target's channel) or `--no-hop` to disable hopping entirely and stay fixed on the adapter's current channel
* Channel hopping improves coverage but trades off continuous listening time on any single channel — faster `--hop-interval` values cover more ground per sweep but spend less time per channel, and vice versa
* The OUI list is a fixed, manually curated set and may not cover every Ring hardware generation or manufacturer range — a non-match doesn't guarantee a device isn't a Ring product
* Devices using MAC address randomization will not match OUI-based detection, regardless of scan conditions
* Client-mode detection depends on the device actively transmitting (e.g. motion-triggered recording, live view, periodic heartbeat traffic) during the scan window — an idle device may not generate traffic to detect, and with no RSSI samples Ringu can't estimate its distance
* Detection is substantially less reliable from a moving vehicle than standing still, due to shorter dwell time and lower chances of channel/timing alignment
* KeyboardInterrupt (Ctrl + C) can be used to stop the scan early, the summary will still print and the CSV will still export with whatever was found
* CSV columns are `mac_addr, ssid, rssi, channel, source, samples, rssi_median, est_distance_m, est_lat, est_lon, maps_url`
  * `source` indicates whether the match came from `beacon/probe-resp`, `data-frame`, or `trilateration` (survey mode)
  * `ssid` and `channel` are only populated for AP-mode matches
  * `rssi` is the signal strength of the first frame seen; `rssi_median` and `est_distance_m` are based on every frame the device transmitted during the scan
  * `est_lat`, `est_lon` and `maps_url` are only populated when a position could be estimated (`--bearing` or `--survey`, with a known starting location)
  * In survey mode, `samples` is the number of spots the device was seen at
* If no duration is provided, the default is 30 seconds

Updates:

**v1.3.0**
* Added approximate location estimation for detected devices, based on signal strength relative to the user's position
* Added an IP geolocation lookup for the user's starting position (city-level), with a Google Maps link, and `--lat`/`--lon` to supply exact coordinates instead
* Added `--no-location` to skip the IP lookup
* Added RSSI sampling on every frame a device transmits, with the median converted to an estimated distance using a log-distance path-loss model
* Added `--tx-power` and `--path-loss` to tune the distance model
* Added `--bearing` to turn a distance estimate plus a compass direction into a lat/lon and Google Maps link
* Added `--survey N` for multi-spot scanning with least-squares trilateration and a fit-error readout
* Added `samples`, `rssi_median`, `est_distance_m`, `est_lat`, `est_lon` and `maps_url` columns to the CSV export
* Fixed RSSI attribution: signal strength is only sampled from frames the device itself transmitted. Previously a reading taken from a frame sent *to* a device (from the access point) would describe the router rather than the device
* Moved CSV export out of `discover_wifi_devices()` into `main()` so location data can be included, and the function now returns its results

**v1.2.0**
* Added automatic channel detection via `iw`, so Ringu only hops channels the connected adapter actually supports instead of relying on a fixed hardcoded list
* Added channel hopping during scans, cycling through supported channels in a background thread while capture continues uninterrupted — previously Ringu only listened on whatever single channel the adapter happened to be set to
* Added `--channels` to manually specify an exact channel list, overriding auto-detection
* Added `--hop-interval` to control how long the adapter dwells on each channel before hopping
* Added `--no-hop` to disable hopping and preserve the old single-channel behavior
* Added a fallback channel list (`1, 6, 11`) used if auto-detection via `iw` fails for any reason
* Fixed a bug in `is_ring_mac()` where OUI matching was case-sensitive and compared against uppercase values, while `scapy` returns MAC addresses in lowercase — this meant OUI-based detection could silently fail to match valid Ring devices
* Changed OUI matching from a substring check (`in`) to a prefix check (`startswith`), so a MAC is only flagged when the OUI genuinely matches its first three bytes, rather than matching anywhere in the address
