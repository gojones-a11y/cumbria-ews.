import os
import json
import time
from datetime import datetime, timezone
import requests
import feedparser
from google import genai
from google.genai import types

FEEDS = {
    "Met Office NW": "https://www.metoffice.gov.uk/public/data/PWSCache/WarningsRSS/Region/nw",
    "Sellafield GOV.UK": "https://www.gov.uk/government/collections/sellafield-ltd-incident-reports-and-notices.atom",
    "ONR Nuclear Reg": "https://www.onr.org.uk/rss-news",
    "NCSC Cyber Alerts": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
    "MI5 UK Threat Level": "https://www.mi5.gov.uk/UKThreatLevel/UKThreatLevel.xml",
    "Home Office Security": "https://www.gov.uk/government/organisations/home-office.atom",
    "UKHSA Health/Bio": "https://www.gov.uk/government/organisations/uk-health-security-agency.atom",
    "DEFRA Animal/Bio": "https://www.gov.uk/government/organisations/department-for-environment-food-rural-affairs.atom",
    "Cabinet Office Crisis": "https://www.gov.uk/government/organisations/cabinet-office.atom",
    "DESNZ Energy Security": "https://www.gov.uk/government/organisations/department-for-energy-security-and-net-zero.atom",
    "BGS UK Earthquakes": "https://quakes.bgs.ac.uk/feeds/MhSeismology.xml"
}

STATE_FILE = "seen_alerts.json"


def fetch_json(url, timeout=20, retries=3):
    for attempt in range(retries):
        try:
            r = requests.get(url, timeout=timeout, headers={"User-Agent": "Cumbria-EWS/2.6"})
            r.raise_for_status()
            return r.json()
        except Exception as e:
            if attempt == retries - 1:
                raise e
            time.sleep(2)


def load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r") as f:
                data = json.load(f)
                if isinstance(data, list):
                    return {"seen": data, "recent_log": [], "last_heartbeat": "", "river_levels": {}}
                data.setdefault("river_levels", {})
                return data
        except Exception:
            pass
    return {"seen": [], "recent_log": [], "last_heartbeat": "", "river_levels": {}}


def save_state(state):
    state["seen"] = state["seen"][-600:]
    state["recent_log"] = state["recent_log"][-25:]
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


def get_telemetry_and_tripwires(state):
    context = []
    tripwires = []
    now_utc = datetime.now(timezone.utc)
    hour_stamp = now_utc.strftime("%Y%m%d%H")
    six_hour_block = f"{now_utc.strftime('%Y%m%d')}-B{now_utc.hour // 6}"

    # 1. Sellafield Plume Vector (Coastal) & CA13 0ZQ Inland Weather (Met Office 1.5km UKV)
    url = (
        "https://api.open-meteo.com/v1/forecast"
        "?latitude=54.42,54.66&longitude=-3.50,-3.41"
        "&current=wind_speed_10m,wind_direction_10m,wind_gusts_10m,pressure_msl"
        "&wind_speed_unit=mph&models=ukmo_seamless"
    )
    try:
        data = fetch_json(url, timeout=20, retries=3)
        sf = data[0].get("current", {})
        ck = data[1].get("current", {})
        sf_speed = sf.get("wind_speed_10m", 0)
        sf_dir = sf.get("wind_direction_10m", 0)
        ck_gusts = ck.get("wind_gusts_10m", 0)
        ck_pressure = ck.get("pressure_msl", 1013)
        eta_mins = round((17.5 / sf_speed) * 60) if sf_speed > 1 else 999

        if 165 <= sf_dir <= 220:
            plume_status = f"BLOWING TOWARD COCKERMOUTH ({sf_speed} mph, ~{eta_mins}m travel time)"
        else:
            plume_status = f"Blowing away from Cockermouth ({sf_speed} mph)"

        context.append(
            f"Sellafield Plume Vector (Coastal): {plume_status}\n"
            f"CA13 0ZQ Inland Weather (Met Office UKV): Gusts {ck_gusts} mph, Pressure {ck_pressure} hPa"
        )
        # Wind gusts are passed strictly as AI context; severe wind alerts rely on Met Office NW & ENWL power cuts.
        if ck_pressure < 965:
            tripwires.append((f"TRIP-PRESS-{six_hour_block}", f"[TELEMETRY TRIPWIRE] Deep low pressure at CA13 0ZQ: {ck_pressure} hPa"))
    except Exception:
        context.append("Weather sensor: Temporarily busy (will re-check in 15 mins)")

    # 2. Upstream Fell Rain Gauges (15-min EA tipping-bucket sensors feeding Cocker & Derwent)
    rain_stations = {
        "Honister (Headwaters)": "577201",
        "Cornhow (Cocker Valley)": "576401",
        "Force Crag Mine (Coledale)": "576801"
    }
    rain_summaries = []
    for r_name, r_id in rain_stations.items():
        try:
            r_url = f"https://environment.data.gov.uk/flood-monitoring/id/stations/{r_id}/readings?_sorted&_limit=12"
            r_data = fetch_json(r_url, timeout=15, retries=2)
            vals = [
                float(item["value"])
                for item in r_data.get("items", [])
                if item.get("value") is not None
            ]
            if vals:
                rain_1h = sum(vals[:4])    # 4 x 15-min intervals = 1 hour
                rain_3h = sum(vals[:12])   # 12 x 15-min intervals = 3 hours
                r_flag = "HEAVY" if (rain_1h >= 15.0 or rain_3h >= 30.0) else "Normal"
                rain_summaries.append(f"{r_name}: {rain_1h:.1f}mm/1h, {rain_3h:.1f}mm/3h ({r_flag})")
                if rain_1h >= 15.0 or rain_3h >= 30.0:
                    tripwires.append((
                        f"TRIP-RAIN-{r_id}-{six_hour_block}",
                        f"[UPSTREAM RAINFALL TRIPWIRE] Heavy fell rainfall at {r_name}: {rain_1h:.1f}mm in 1h ({rain_3h:.1f}mm in 3h)"
                    ))
        except Exception:
            pass
    if rain_summaries:
        context.append("Upstream Fell Rainfall: " + " | ".join(rain_summaries))

    # 3. Upstream & Town River Gauges (Verified 15-min Stage Measures & Velocity Tracking)
    stations = {
        "Cocker (Scalehill Upstream)": ("751612", 0.97),
        "Bassenthwaite Lake (Castle Howe)": ("751020", 2.07),
        "Derwent (Kingfisher)": ("752020", 1.80),
        "Derwent (Ouse Bridge)": ("751110", 2.10),
        "River Cocker (Town)": ("751690", 1.80)
    }
    prev_levels = state.get("river_levels", {})
    new_levels = dict(prev_levels)
    levels = []

    for name, (st_id, threshold) in stations.items():
        try:
            measure_url = f"https://environment.data.gov.uk/flood-monitoring/id/measures/{st_id}-level-stage-i-15_min-m"
            r = fetch_json(measure_url, timeout=15, retries=2)
            val = r.get("items", {}).get("latestReading", {}).get("value")
            if val is not None:
                prev_val = prev_levels.get(st_id)
                delta = (val - prev_val) if prev_val is not None else 0.0
                new_levels[st_id] = val
                status = "HIGH" if val >= threshold else ("SURGING" if delta >= 0.20 else "Normal")
                delta_str = f" (+{delta:.2f}m)" if delta >= 0.05 else ""
                levels.append(f"{name}: {val:.2f}m{delta_str} ({status})")
                if val >= threshold:
                    tripwires.append((
                        f"TRIP-RIVER-{st_id}-{six_hour_block}",
                        f"[RIVER SURGE TRIPWIRE] {name} has reached {val:.2f}m (Flood threshold: {threshold}m)"
                    ))
                elif delta >= 0.20:
                    tripwires.append((
                        f"TRIP-RISE-{st_id}-{hour_stamp}",
                        f"[RAPID RISE TRIPWIRE] {name} surged by +{delta:.2f}m in 15 mins (Current: {val:.2f}m)"
                    ))
        except Exception:
            pass
    state["river_levels"] = new_levels
    if levels:
        context.append("Rivers & Catchment: " + " | ".join(levels))

    # 4. NOAA Space Weather / Solar Storm Kp-Index
    try:
        kp_data = fetch_json("https://services.swpc.noaa.gov/products/noaa-planetary-k-index.json", timeout=15, retries=2)
        latest_kp = float(kp_data[-1][1])
        kp_status = "STORM WARNING" if latest_kp >= 7.0 else "Calm"
        context.append(f"Space Weather: {kp_status} (Kp {latest_kp})")
        if latest_kp >= 7.0:
            tripwires.append((
                f"TRIP-KP-{now_utc.strftime('%Y%m%d')}",
                f"[SPACE WEATHER TRIPWIRE] Severe Geomagnetic Storm in progress (Kp {latest_kp}). Risk to rural grid and GPS."
            ))
    except Exception:
        pass

    return "\n".join(context), tripwires


def get_enwl_power_cuts():
    url = "https://electricitynorthwest.opendatasoft.com/api/explore/v2.1/catalog/datasets/sp-enw-live-neop/records?limit=50"
    alerts = []
    try:
        r = fetch_json(url, timeout=15, retries=2)
        for rec in r.get("results", []):
            pc = str(rec.get("postcode", ""))
            volt = str(rec.get("voltagelevel", "LV"))
            if any(sector in pc for sector in ["CA13", "CA14", "CA15"]) or "EHV" in volt or "132" in volt:
                fid = rec.get("fault_id", "unknown")
                status = rec.get("status", "Active")
                off = rec.get("confirmedoff", 0)
                etr = rec.get("etr", "Unknown")
                uid = f"ENWL-{fid}-{status}"
                alerts.append((uid, f"[ENWL Power Cut] Postcode: {pc} | Voltage: {volt} | Customers off: {off} | Status: {status} | Est Restore: {etr}"))
    except Exception:
        pass
    return alerts


def get_cumbria_floods():
    url = "https://environment.data.gov.uk/flood-monitoring/id/floods?county=Cumbria"
    all_alerts = []
    local_critical = []
    local_keywords = ("cocker", "derwent", "cockermouth", "bassenthwaite", "keswick", "workington", "marron", "crummock", "buttermere", "allerdale")
    try:
        r = fetch_json(url, timeout=15, retries=2)
        for item in r.get("items", []):
            sev = item.get("severityLevel", 4)
            if sev <= 3:
                uid = f"EA-{item.get('floodAreaID')}-{sev}"
                desc = item.get("description", "")
                msg = item.get("message", "")[:350]
                text = f"[EA Flood Severity {sev}] {desc}: {msg}"
                all_alerts.append((uid, text))
                if sev <= 2 or any(k in (desc + " " + msg).lower() for k in local_keywords):
                    local_critical.append((uid, text))
    except Exception:
        pass
    return all_alerts, local_critical


def send_ntfy(topic, title, message, priority="default"):
    headers = {"Title": title.encode("utf-8"), "Priority": priority, "Tags": "warning,uk"}
    requests.post(f"https://ntfy.sh/{topic}", data=message.encode("utf-8"), headers=headers, timeout=15)


def main():
    state = load_state()
    seen = set(state["seen"])
    new_entries = []

    # 1. Fetch RSS Feeds with strict 15-second network timeout protection
    for source, url in FEEDS.items():
        try:
            r = requests.get(url, timeout=15, headers={"User-Agent": "Cumbria-EWS/2.6"})
            r.raise_for_status()
            feed = feedparser.parse(r.content)
            for entry in feed.entries[:4]:
                base_id = entry.get("id") or entry.get("link") or entry.get("title")
                updated = entry.get("updated") or entry.get("published") or ""
                title = entry.get("title", "")
                uid = f"{base_id}-{updated}-{title}"
                if base_id and uid not in seen:
                    new_entries.append((uid, f"[{source}] {title} - {entry.get('summary', '')[:300]}"))
        except Exception:
            pass

    telemetry, tripwires = get_telemetry_and_tripwires(state)
    all_floods, local_floods = get_cumbria_floods()
    power_cuts = get_enwl_power_cuts()

    for uid, text in all_floods + power_cuts + tripwires:
        if uid not in seen:
            new_entries.append((uid, text))

    unseen_critical = [text for uid, text in (local_floods + power_cuts + tripwires) if uid not in seen]

    ntfy_topic = os.environ["NTFY_TOPIC"]
    now_utc = datetime.now(timezone.utc)
    week_id = now_utc.strftime("%Y-W%W")

    # Sunday Morning Weekly Heartbeat (After 08:00 UTC on Sundays)
    if now_utc.weekday() == 6 and now_utc.hour >= 8 and state.get("last_heartbeat") != week_id:
        send_ntfy(
            ntfy_topic,
            "HomeGuard EWS Weekly Check-In",
            f"All UK feeds and upstream catchment sensors are active and watching.\n\n{telemetry}",
            priority="default"
        )
        state["last_heartbeat"] = week_id

    if not new_entries:
        state["seen"] = list(seen)
        save_state(state)
        return

    with open("prompt.txt", "r") as f:
        system_prompt = f.read()

    batch_text = "\n".join([text for _, text in new_entries])
    recent_context = "\n".join(state.get("recent_log", [])[-10:]) or "None"

    for uid, text in new_entries:
        seen.add(uid)
        state["recent_log"].append(text[:200])

    payload = (
        f"LIVE LOCAL & CATCHMENT TELEMETRY:\n{telemetry}\n\n"
        f"RECENT 24H CONTEXT:\n{recent_context}\n\n"
        f"NEW INCOMING EVENTS TO ANALYZE:\n{batch_text}"
    )

    try:
        client = genai.Client(
            api_key=os.environ["GEMINI_API_KEY"],
            http_options=types.HttpOptions(timeout=45000)
        )
        response = None
        for attempt in range(3):
            try:
                response = client.models.generate_content(
                    model="gemini-2.5-flash",
                    contents=payload,
                    config=types.GenerateContentConfig(
                        system_instruction=system_prompt,
                        response_mime_type="application/json",
                    ),
                )
                break
            except Exception as api_err:
                if attempt == 2:
                    raise api_err
                time.sleep(3 * (attempt + 1))

        clean_json = response.text.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        result = json.loads(clean_json)
        if result.get("should_alert"):
            send_ntfy(
                ntfy_topic,
                result.get("title", "HomeGuard EWS Alert"),
                result.get("message", batch_text),
                result.get("priority", "default")
            )
    except Exception as e:
        print(f"Compound analysis error: {e}")
        # Fail-Safe Bypass: Never drop a hard physical tripwire, local flood, or local power cut if AI is unreachable
        if unseen_critical:
            fallback_msg = (
                "WHAT IS HAPPENING:\n" + "\n".join(unseen_critical) +
                f"\n\nRISK TO CA13 0ZQ (LIVE TELEMETRY):\n{telemetry}\n\n"
                "WHAT TO DO NOW:\nCheck local conditions immediately (AI summary bypassed due to API timeout)."
            )
            send_ntfy(ntfy_topic, "⚠️ HomeGuard EWS Fail-Safe Alert", fallback_msg, priority="urgent")

    state["seen"] = list(seen)
    save_state(state)


if __name__ == "__main__":
    main()
            
