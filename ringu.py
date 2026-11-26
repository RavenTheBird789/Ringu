# Ringu
# Ring camera/device detection tool

import argparse
import sys
import csv
import json
import math
import statistics
import subprocess
import threading
import time
import re
import urllib.request
from collections import defaultdict
from scapy.all import sniff, Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt

def blue(text: str) -> str:
    return f"\033[94m{text}\033[0m"

def bold(text: str) -> str:
    return f"\033[1m{text}\033[0m"

def red(text: str) -> str:
    return f"\033[91m{text}\033[0m"

def green(text: str) -> str:
    return f"\033[92m{text}\033[0m"

mac_oui_list = ["54:E0:19", "00:B4:63", "18:7F:88", "24:2B:D6", "34:3E:A4", "50:E4:67", "5C:47:5E", "64:9A:63", "90:48:6C", "9C:76:13", "AC:9F:C3", "C4:DB:AD", "CC:3B:FB"]

# This fallback list is only used if auto-detection fails and no --channels override is given
FALLBACK_CHANNELS = [1, 6, 11]

# Path-loss model defaults: RSSI expected at 1 m, and the path-loss exponent
# (2.0 = free space, ~2.7-3.5 = indoors / through walls)
DEFAULT_TX_POWER = -40
DEFAULT_PATH_LOSS = 2.7

EARTH_RADIUS_M = 6371000.0

CSV_FIELDS = ["mac_addr", "ssid", "rssi", "channel", "source", "samples",
              "rssi_median", "est_distance_m", "est_lat", "est_lon", "maps_url"]

def ring_art():
    art = ["     ▄▄▄▄▄▄▄▄▄    ",
           "   ▄█▀▀     ▀▀█▄  ",
           "  ██           ██ ",
           " ██             ██",
           " ██             ██",
           "  ██           ██ ",
           "   ▀█▄▄     ▄▄█▀  ",
           "     ▀▀▀▀▀▀▀▀▀    "]
    for line in art:
        print(blue(line))

def trademark(main):
    def wrapper():
        title = "Ringu"
        author = "By: RavenTheBird789"
        version = "1.3.0"
        ring_art()
        print(red(f"{title:^20}"))
        print(blue("-" * 19))
        print(f"{version:^19}")
        print(blue("-" * 19))
        print(bold(red(f"{author:^18}")))
        print(blue("-" * 19) + "\n")
        main()
    return wrapper

def is_ring_mac(mac_addr):
    if mac_addr is None:
        return False
    normalized = mac_addr.lower()
    return any(normalized.startswith(oui.lower()) for oui in mac_oui_list)

# ---------------------------------------------------------------------------
# Location helpers
# ---------------------------------------------------------------------------

def maps_url(lat, lon, zoom=8):
    return f"https://www.google.com/maps/@{lat},{lon},{zoom}z"

def get_ip_location(timeout=5):
    """
    Approximate the user's location from their public IP.
    Returns (lat, lon) or None. Needs internet access, so run this BEFORE the
    adapter is put into monitor mode (or pass --lat/--lon instead).
    Accuracy is typically city-level (kilometres), not street-level.
    """
    try:
        req = urllib.request.Request("https://ipapi.co/json/",
                                     headers={"User-Agent": "ringu/1.3"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ip_data = json.load(resp)
    except Exception:
        return None

    lat = ip_data.get('latitude', 0)
    lon = ip_data.get('longitude', 0)
    if not lat and not lon:
        return None
    return float(lat), float(lon)

def get_rssi(pkt):
    try:
        return int(pkt.dBm_AntSignal)
    except Exception:
        return None

def estimate_distance(rssi, tx_power=DEFAULT_TX_POWER, path_loss=DEFAULT_PATH_LOSS):
    """
    Log-distance path loss model:  d = 10 ** ((tx_power - rssi) / (10 * n))
    Treat the result as a rough range (often off by 50% or more indoors).
    """
    return 10 ** ((tx_power - rssi) / (10 * path_loss))

def meters_to_latlon(lat, lon, east_m, north_m):
    """Flat-earth offset; fine for the few hundred metres Wi-Fi can reach."""
    dlat = math.degrees(north_m / EARTH_RADIUS_M)
    dlon = math.degrees(east_m / (EARTH_RADIUS_M * math.cos(math.radians(lat))))
    return lat + dlat, lon + dlon

def offset_by_bearing(lat, lon, distance_m, bearing_deg):
    """Point `distance_m` away from (lat, lon) along a compass bearing (0 = N, 90 = E)."""
    b = math.radians(bearing_deg)
    return meters_to_latlon(lat, lon, distance_m * math.sin(b), distance_m * math.cos(b))

def trilaterate(points):
    """
    Least-squares position from >= 3 non-collinear (x, y, distance) tuples,
    all in meters. Returns (x, y) or None if the geometry is degenerate.
    """
    x0, y0, d0 = points[0]
    a11 = a12 = a22 = b1 = b2 = 0.0
    for x, y, d in points[1:]:
        ax = 2 * (x - x0)
        ay = 2 * (y - y0)
        b = d0 ** 2 - d ** 2 + x ** 2 - x0 ** 2 + y ** 2 - y0 ** 2
        a11 += ax * ax
        a12 += ax * ay
        a22 += ay * ay
        b1 += ax * b
        b2 += ay * b
    det = a11 * a22 - a12 * a12
    if abs(det) < 1e-9:
        return None
    return (b1 * a22 - b2 * a12) / det, (a11 * b2 - a12 * b1) / det

def export_csv(results, path):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction="ignore", restval="")
        writer.writeheader()
        writer.writerows(results)
    print(green(f"[*] Exported {len(results)} devices to {path}"))

# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def detect_supported_channels(interface):
    """
    Query the adapter's actual supported channels via `iw list`.
    Returns a sorted list of channel numbers, or None if detection fails.
    """
    try:
        phy_result = subprocess.run(
            ["iw", "dev", interface, "info"],
            capture_output=True, text=True, timeout=5
        )
        phy_match = re.search(r"wiphy\s+(\d+)", phy_result.stdout)
        if not phy_match:
            return None
        phy_num = phy_match.group(1)

        iw_result = subprocess.run(
            ["iw", f"phy{phy_num}", "info"],
            capture_output=True, text=True, timeout=5
        )
        output = iw_result.stdout
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        return None

    channels = []
    for line in output.splitlines():
        if "MHz" not in line or "[" not in line:
            continue
        if "disabled" in line.lower():
            continue
        match = re.search(r"\[(\d+)\]", line)
        if match:
            channels.append(int(match.group(1)))

    return sorted(set(channels)) if channels else None

def channel_hopper(interface, channels, stop_event, hop_interval=0.5):
    """
    Background thread: cycles the interface through the given channel list.
    """
    while not stop_event.is_set():
        for ch in channels:
            if stop_event.is_set():
                break
            try:
                subprocess.run(
                    ["iw", "dev", interface, "set", "channel", str(ch)],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
            except subprocess.CalledProcessError:
                continue
            time.sleep(hop_interval)

def discover_wifi_devices(interface, duration=30, hop=True, hop_interval=0.5, channels=None,
                          tx_power=DEFAULT_TX_POWER, path_loss=DEFAULT_PATH_LOSS):
    """
    Passively discover nearby Ring devices via:
      1. Beacon/probe-response frames (AP-mode, e.g. Ring in setup mode)
      2. Data frame MAC headers (client-mode, e.g. Ring already on a network)

    Every frame transmitted by a device is also sampled for signal strength, and the
    median RSSI is converted to an estimated distance.

    Args:
        interface (str): WiFi adapter in monitor mode (e.g. 'wlan0mon')
        duration (int): how long to scan, in seconds (default 30)
        hop (bool): whether to channel-hop during the scan (default True)
        hop_interval (float): seconds spent on each channel before hopping
        channels (list[int] or None): explicit channel list to use; if None, auto-detect
        tx_power (float): expected RSSI at 1 m for the path-loss model
        path_loss (float): path-loss exponent for the path-loss model

    Returns:
        list[dict]: one entry per detected device, including rssi_median,
                    samples and est_distance_m when RSSI data was captured.
    """
    found_any = False
    results = []
    seen_macs = set()
    rssi_samples = defaultdict(list)

    if hop:
        if channels is None:
            detected = detect_supported_channels(interface)
            if detected:
                channels = detected
                print(green(f"[*] Auto-detected {len(channels)} supported channel(s): {channels}"))
            else:
                channels = FALLBACK_CHANNELS
                print(red(f"[!] Could not auto-detect supported channels — "
                           f"falling back to {channels}. Use --channels to override."))
        else:
            print(green(f"[*] Using manually specified channels: {channels}"))

    stop_event = threading.Event()
    hopper_thread = None

    if hop:
        hopper_thread = threading.Thread(
            target=channel_hopper,
            args=(interface, channels, stop_event, hop_interval),
            daemon=True
        )
        hopper_thread.start()

    def handle_ap_frame(pkt):
        nonlocal found_any

        mac_addr = pkt[Dot11].addr2
        ssid = None
        channel = None
        rssi = get_rssi(pkt)

        elt = pkt.getlayer(Dot11Elt)
        while elt:
            if elt.ID == 0:
                try:
                    ssid = elt.info.decode(errors="replace")
                except Exception:
                    ssid = None
            elif elt.ID == 3:
                try:
                    channel = ord(elt.info)
                except Exception:
                    channel = None
            elt = elt.payload.getlayer(Dot11Elt)

        if mac_addr is None:
            return

        matched = is_ring_mac(mac_addr)
        if ssid is not None and "Ring" in ssid:
            matched = True

        if matched and mac_addr not in seen_macs:
            seen_macs.add(mac_addr)
            found_any = True
            print(green("Ring Device Detected! (AP mode)"))
            print(f"MAC: {mac_addr}  Name: {ssid}  RSSI: {rssi}  Channel: {channel}\n")
            results.append({
                "mac_addr": mac_addr,
                "ssid": ssid,
                "rssi": rssi,
                "channel": channel,
                "source": "beacon/probe-resp",
            })

    def handle_data_frame(pkt):
        nonlocal found_any

        dot11 = pkt[Dot11]
        to_ds = dot11.FCfield & 0x1 != 0
        from_ds = dot11.FCfield & 0x2 != 0

        if to_ds and not from_ds:
            client_mac = dot11.addr2
        elif from_ds and not to_ds:
            client_mac = dot11.addr1
        else:
            return

        rssi = get_rssi(pkt)

        if client_mac is None:
            return

        if is_ring_mac(client_mac) and client_mac not in seen_macs:
            seen_macs.add(client_mac)
            found_any = True
            print(green("Ring Device Detected! (connected client)"))
            print(f"MAC: {client_mac}  RSSI: {rssi}\n")
            results.append({
                "mac_addr": client_mac,
                "ssid": None,
                "rssi": rssi,
                "channel": None,
                "source": "data-frame",
            })

    def handle_packet(pkt):
        if not pkt.haslayer(Dot11):
            return

        # Sample signal strength only from frames the device itself transmitted
        # (addr2 = transmitter). In from-DS data frames the Ring is the receiver, so
        # the RSSI there belongs to the access point and would skew the distance.
        tx = pkt[Dot11].addr2
        if tx is not None:
            rssi = get_rssi(pkt)
            if rssi is not None:
                rssi_samples[tx.lower()].append(rssi)

        if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
            handle_ap_frame(pkt)
        elif pkt.type == 2:
            handle_data_frame(pkt)

    try:
        sniff(iface=interface, prn=handle_packet, timeout=duration, store=False)
    finally:
        stop_event.set()
        if hopper_thread is not None:
            hopper_thread.join(timeout=2)

    if not found_any:
        print(red(f"[!] No ring devices found within {duration} seconds."))

    for r in results:
        samples = rssi_samples.get(r["mac_addr"].lower(), [])
        r["samples"] = len(samples)
        if samples:
            r["rssi_median"] = statistics.median(samples)
            r["est_distance_m"] = round(estimate_distance(r["rssi_median"], tx_power, path_loss), 1)

    return results

# ---------------------------------------------------------------------------
# Location reporting
# ---------------------------------------------------------------------------

def report_single_scan(results, observer, bearing):
    """Print distance (and a lat/lon estimate if a bearing was supplied) per device."""
    print()
    for r in results:
        d = r.get("est_distance_m")
        if d is None:
            print(red(f"[!] {r['mac_addr']}: no RSSI samples captured, cannot estimate distance"))
            continue

        print(bold(f"{r['mac_addr']}: ~{d} m away") +
              f"  (median RSSI {r['rssi_median']} dBm, {r['samples']} samples)")

        if observer is None:
            print("    No observer location available (pass --lat/--lon), distance only.")
        elif bearing is not None:
            lat, lon = offset_by_bearing(observer[0], observer[1], d, bearing)
            r["est_lat"], r["est_lon"] = round(lat, 6), round(lon, 6)
            r["maps_url"] = maps_url(r["est_lat"], r["est_lon"], 19)
            print(green(f"    Estimated position: {r['est_lat']}, {r['est_lon']}"))
            print(f"    {r['maps_url']}")
        else:
            print(f"    One scan gives range only: the device is somewhere on a ~{d} m "
                  f"circle around you.")
            print("    Add --bearing <deg> (direction of strongest signal) or use "
                  "--survey 3 to pin it down.")
    print()

def run_survey(args, observer, manual_channels):
    """
    Scan from several spots, then trilaterate each device from the distance
    estimates. Stop 1 is the origin; later stops are entered as meters east/north
    of it. Spread the stops out (10 m+) and avoid putting them in a straight line.
    """
    track = defaultdict(list)

    for i in range(args.survey):
        if i == 0:
            x, y = 0.0, 0.0
            print(bold(f"Stop 1/{args.survey}: scanning from your starting point (origin)."))
        else:
            while True:
                raw = input(f"Stop {i + 1}/{args.survey}: move, then enter your offset from the "
                            f"start in meters as 'east,north' (e.g. 12,-8): ")
                try:
                    x, y = [float(v) for v in raw.split(",")]
                    break
                except ValueError:
                    print(red("[!] Enter two numbers separated by a comma, like 12,-8"))

        results = discover_wifi_devices(
            args.wifi_iface,
            duration=args.duration,
            hop=not args.no_hop,
            hop_interval=args.hop_interval,
            channels=manual_channels,
            tx_power=args.tx_power,
            path_loss=args.path_loss,
        )
        for r in results:
            if r.get("est_distance_m") is not None:
                track[r["mac_addr"]].append((x, y, r["est_distance_m"]))

    final = []
    print()
    for mac, pts in track.items():
        if len(pts) < 3:
            print(red(f"[!] {mac}: seen at only {len(pts)} stop(s), need at least 3"))
            continue
        sol = trilaterate(pts)
        if sol is None:
            print(red(f"[!] {mac}: stops are in a straight line, cannot solve. "
                      f"Spread them out in a triangle."))
            continue

        east, north = sol
        fit_err = sum(abs(math.hypot(east - px, north - py) - d) for px, py, d in pts) / len(pts)
        entry = {"mac_addr": mac, "source": "trilateration", "samples": len(pts)}

        print(bold(f"{mac}: ~{east:.1f} m east, {north:.1f} m north of the start") +
              f"  (fit error ~{fit_err:.1f} m)")
        if observer is not None:
            lat, lon = meters_to_latlon(observer[0], observer[1], east, north)
            entry["est_lat"], entry["est_lon"] = round(lat, 6), round(lon, 6)
            entry["maps_url"] = maps_url(entry["est_lat"], entry["est_lon"], 19)
            print(green(f"    Estimated position: {entry['est_lat']}, {entry['est_lon']}"))
            print(f"    {entry['maps_url']}")
        final.append(entry)
    print()
    return final

@trademark
def main():
    ap = argparse.ArgumentParser(
        description="Passive WiFi scanner - discovers nearby Ring devices via AP beacons and client data frames.",
        epilog="Example: sudo python3 ringu.py --wifi-iface wlan0mon -d 20 -o scan.csv"
    )
    ap.add_argument("-d", "--duration", type=int, default=30,
                     help="Scan duration in seconds (default: 30)")
    ap.add_argument("--wifi-iface", required=True,
                     help="WiFi interface already in monitor mode (e.g. wlan0mon)")
    ap.add_argument("-o", "--output",
                     help="Export results to a CSV file")
    ap.add_argument("--no-hop", action="store_true",
                     help="Disable channel hopping and stay on the adapter's current channel")
    ap.add_argument("--hop-interval", type=float, default=0.5,
                     help="Seconds spent on each channel while hopping (default: 0.5)")
    ap.add_argument("--channels", type=str,
                     help="Comma-separated list of channels to hop (e.g. 1,6,11). "
                          "Overrides auto-detection.")

    loc = ap.add_argument_group("location estimation")
    loc.add_argument("--lat", type=float,
                     help="Your latitude (e.g. from your phone's GPS). Overrides IP lookup.")
    loc.add_argument("--lon", type=float,
                     help="Your longitude. Must be given together with --lat.")
    loc.add_argument("--no-location", action="store_true",
                     help="Skip the IP geolocation lookup")
    loc.add_argument("--bearing", type=float,
                     help="Compass bearing in degrees (0=N, 90=E) toward the strongest signal. "
                          "Combined with the RSSI distance, gives a lat/lon estimate.")
    loc.add_argument("--survey", type=int, metavar="N",
                     help="Scan from N spots (3+) and trilaterate the device position")
    loc.add_argument("--tx-power", type=float, default=DEFAULT_TX_POWER,
                     help=f"Expected RSSI at 1 m in dBm (default: {DEFAULT_TX_POWER})")
    loc.add_argument("--path-loss", type=float, default=DEFAULT_PATH_LOSS,
                     help=f"Path-loss exponent: ~2 open air, 2.7-3.5 indoors (default: {DEFAULT_PATH_LOSS})")
    args = ap.parse_args()

    if not args.wifi_iface:
        print(red("[!] --wifi-iface is required for WiFi scanning."))
        sys.exit(1)

    if (args.lat is None) != (args.lon is None):
        ap.error("--lat and --lon must be given together")
    if args.survey is not None and args.survey < 3:
        ap.error("--survey needs at least 3 stops")

    manual_channels = None
    if args.channels:
        try:
            manual_channels = [int(c.strip()) for c in args.channels.split(",")]
        except ValueError:
            print(red("[!] --channels must be a comma-separated list of integers, e.g. 1,6,11"))
            sys.exit(1)

    # Resolve the observer's location first: a monitor-mode adapter usually has no
    # internet, so the IP lookup has to happen before scanning (or be skipped).
    observer = None
    if args.lat is not None:
        observer = (args.lat, args.lon)
        print(green(f"[*] Using manual location: {args.lat}, {args.lon}"))
    elif not args.no_location:
        observer = get_ip_location()
        if observer:
            print(green(f"[*] Approximate location from IP: {observer[0]}, {observer[1]} "
                        f"(city-level accuracy only)"))
            print(f"    {maps_url(observer[0], observer[1], 8)}")
        else:
            print(red("[!] IP geolocation failed (no internet?). "
                      "Pass --lat/--lon for position estimates."))

    if args.survey:
        final = run_survey(args, observer, manual_channels)
    else:
        final = discover_wifi_devices(
            args.wifi_iface,
            duration=args.duration,
            hop=not args.no_hop,
            hop_interval=args.hop_interval,
            channels=manual_channels,
            tx_power=args.tx_power,
            path_loss=args.path_loss,
        )
        report_single_scan(final, observer, args.bearing)

    if args.output and final:
        export_csv(final, args.output)

if __name__ == "__main__":
    main()