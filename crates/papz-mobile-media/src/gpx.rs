//! Pure-Rust GPX 1.1 & KML route parser and great-circle spherical route interpolator.

use crate::MediaError;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// IUGG mean Earth radius in meters.
const EARTH_RADIUS_M: f64 = 6_371_008.8;
const DEFAULT_FALLBACK_SPEED_MPS: f64 = 1.4;

/// Single geographic route waypoint parsed from GPX or KML.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoWaypoint {
    pub lat: f64,
    pub lon: f64,
    pub elevation_m: Option<f64>,
    pub time_offset_ms: Option<u64>,
}

/// Interpolated time-stamped GPS fix suitable for emulator/device location playback.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoFix {
    pub lat: f64,
    pub lon: f64,
    pub altitude_m: f64,
    pub bearing_deg: f32,
    pub speed_mps: f32,
    pub offset_ms: u64,
}

/// Parses GPX 1.1 XML (`<trkpt>`, `<rtept>`, or `<wpt>`), preserving optional `<ele>` and
/// relative ISO-8601 `<time>` offsets.
///
/// # Errors
/// Returns [`MediaError::Route`] on malformed XML, invalid coordinates, or zero waypoints.
pub fn parse_gpx(xml: &str) -> Result<Vec<GeoWaypoint>, MediaError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| MediaError::Route(format!("invalid GPX XML: {e}")))?;

    // Prefer track points, falling back to route points, then standalone waypoints.
    let mut nodes: Vec<roxmltree::Node<'_, '_>> = doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "trkpt")
        .collect();
    if nodes.is_empty() {
        nodes = doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "rtept")
            .collect();
    }
    if nodes.is_empty() {
        nodes = doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "wpt")
            .collect();
    }
    if nodes.is_empty() {
        return Err(MediaError::Route(
            "GPX document contains no <trkpt>, <rtept>, or <wpt> elements".to_owned(),
        ));
    }

    let mut base_time_ms: Option<i64> = None;
    let mut waypoints = Vec::with_capacity(nodes.len());

    for node in nodes {
        let lat_raw = node
            .attribute("lat")
            .ok_or_else(|| MediaError::Route("GPX point missing 'lat' attribute".to_owned()))?;
        let lon_raw = node
            .attribute("lon")
            .ok_or_else(|| MediaError::Route("GPX point missing 'lon' attribute".to_owned()))?;
        let lat: f64 = lat_raw
            .trim()
            .parse()
            .map_err(|e| MediaError::Route(format!("invalid GPX lat '{lat_raw}': {e}")))?;
        let lon: f64 = lon_raw
            .trim()
            .parse()
            .map_err(|e| MediaError::Route(format!("invalid GPX lon '{lon_raw}': {e}")))?;
        validate_lat_lon(lat, lon)?;

        let elevation_m = node
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "ele")
            .and_then(|c| c.text())
            .and_then(|t| t.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite());

        let time_offset_ms = node
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "time")
            .and_then(|c| c.text())
            .and_then(|t| parse_iso8601_utc_ms(t.trim()))
            .map(|ts_ms| {
                let origin = *base_time_ms.get_or_insert(ts_ms);
                u64::try_from(ts_ms.saturating_sub(origin)).unwrap_or(0)
            });

        waypoints.push(GeoWaypoint {
            lat,
            lon,
            elevation_m,
            time_offset_ms,
        });
    }

    Ok(waypoints)
}

/// Parses KML XML `<coordinates>lon,lat[,alt]</coordinates>` tuples into [`GeoWaypoint`]s.
///
/// # Errors
/// Returns [`MediaError::Route`] on malformed XML, invalid coordinate tuples, or zero waypoints.
pub fn parse_kml(xml: &str) -> Result<Vec<GeoWaypoint>, MediaError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| MediaError::Route(format!("invalid KML XML: {e}")))?;

    let mut waypoints = Vec::new();
    for node in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "coordinates")
    {
        let Some(text) = node.text() else {
            continue;
        };
        for tuple in text.split_whitespace() {
            let mut parts = tuple.split(',');
            let Some(lon_s) = parts.next() else {
                continue;
            };
            let Some(lat_s) = parts.next() else {
                return Err(MediaError::Route(format!(
                    "malformed KML coordinate tuple '{tuple}' (expected lon,lat[,alt])"
                )));
            };
            let lon: f64 = lon_s
                .parse()
                .map_err(|e| MediaError::Route(format!("invalid KML lon '{lon_s}': {e}")))?;
            let lat: f64 = lat_s
                .parse()
                .map_err(|e| MediaError::Route(format!("invalid KML lat '{lat_s}': {e}")))?;
            validate_lat_lon(lat, lon)?;

            let elevation_m = match parts.next() {
                Some(alt_s) if !alt_s.is_empty() => {
                    let alt: f64 = alt_s.parse().map_err(|e| {
                        MediaError::Route(format!("invalid KML altitude '{alt_s}': {e}"))
                    })?;
                    if alt.is_finite() {
                        Some(alt)
                    } else {
                        None
                    }
                }
                _ => None,
            };

            waypoints.push(GeoWaypoint {
                lat,
                lon,
                elevation_m,
                time_offset_ms: None,
            });
        }
    }

    if waypoints.is_empty() {
        return Err(MediaError::Route(
            "KML document contains no <coordinates> tuples".to_owned(),
        ));
    }
    Ok(waypoints)
}

/// Auto-detects GPX vs KML by file extension or XML root element and parses route waypoints.
///
/// # Errors
/// Returns [`MediaError::Io`] on read failure or [`MediaError::Route`] if format/content is invalid.
pub fn parse_route_file(path: &Path) -> Result<Vec<GeoWaypoint>, MediaError> {
    let xml = std::fs::read_to_string(path)?;

    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("gpx") {
            return parse_gpx(&xml);
        }
        if ext.eq_ignore_ascii_case("kml") {
            return parse_kml(&xml);
        }
    }

    let doc = roxmltree::Document::parse(&xml)
        .map_err(|e| MediaError::Route(format!("invalid route XML: {e}")))?;
    let root_name = doc.root_element().tag_name().name();
    if root_name.eq_ignore_ascii_case("gpx") {
        parse_gpx(&xml)
    } else if root_name.eq_ignore_ascii_case("kml") {
        parse_kml(&xml)
    } else {
        Err(MediaError::Route(format!(
            "unrecognized route XML root element '<{root_name}>' (expected <gpx> or <kml>)"
        )))
    }
}

/// Computes great-circle Haversine distance in meters between two WGS-84 coordinates.
#[must_use]
pub fn haversine_meters(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let phi1 = lat1.to_radians();
    let phi2 = lat2.to_radians();
    let d_phi = (lat2 - lat1).to_radians();
    let d_lam = (lon2 - lon1).to_radians();

    let sin_half_phi = (d_phi * 0.5).sin();
    let sin_half_lam = (d_lam * 0.5).sin();
    let a = (sin_half_phi * sin_half_phi + phi1.cos() * phi2.cos() * sin_half_lam * sin_half_lam)
        .clamp(0.0, 1.0);
    let c = 2.0 * a.sqrt().atan2((1.0 - a).sqrt());
    EARTH_RADIUS_M * c
}

/// Computes initial forward azimuth (bearing) in degrees `[0.0, 360.0)` from point 1 to point 2.
#[must_use]
pub fn initial_bearing_deg(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f32 {
    if (lat1 - lat2).abs() < 1e-12 && (lon1 - lon2).abs() < 1e-12 {
        return 0.0;
    }
    let phi1 = lat1.to_radians();
    let phi2 = lat2.to_radians();
    let d_lam = (lon2 - lon1).to_radians();

    let y = d_lam.sin() * phi2.cos();
    let x = phi1.cos() * phi2.sin() - phi1.sin() * phi2.cos() * d_lam.cos();
    let deg = (y.atan2(x).to_degrees() + 360.0) % 360.0;
    deg as f32
}

/// Interpolates `waypoints` along great-circle arcs at `speed_mps` meters/second, sampling every
/// `step_ms` milliseconds.
///
/// If `speed_mps <= 0.0`, segment durations are derived from waypoint `time_offset_ms` when
/// present (or fall back to `1.4 m/s` walking speed).
#[must_use]
pub fn interpolate_route(waypoints: &[GeoWaypoint], speed_mps: f64, step_ms: u64) -> Vec<GeoFix> {
    if waypoints.is_empty() {
        return Vec::new();
    }
    if waypoints.len() == 1 {
        let wp = &waypoints[0];
        return vec![GeoFix {
            lat: wp.lat,
            lon: wp.lon,
            altitude_m: wp.elevation_m.unwrap_or(0.0),
            bearing_deg: 0.0,
            speed_mps: 0.0,
            offset_ms: 0,
        }];
    }

    let step = step_ms.max(1);
    let explicit_speed = if speed_mps > 0.0 && speed_mps.is_finite() {
        Some(speed_mps)
    } else {
        None
    };

    // 1. Precompute segment timing windows and kinematics.
    struct Segment {
        start_ms: u64,
        end_ms: u64,
        a: usize,
        b: usize,
        speed_mps: f32,
        bearing_deg: f32,
    }

    let mut segments = Vec::with_capacity(waypoints.len() - 1);
    let mut cursor_ms: u64 = 0;

    for idx in 0..(waypoints.len() - 1) {
        let a = &waypoints[idx];
        let b = &waypoints[idx + 1];
        let dist_m = haversine_meters(a.lat, a.lon, b.lat, b.lon);
        let bearing_deg = initial_bearing_deg(a.lat, a.lon, b.lat, b.lon);

        let (seg_dur_ms, seg_speed_mps) = if let Some(spd) = explicit_speed {
            let dur = ((dist_m / spd) * 1000.0).round() as u64;
            (dur, spd as f32)
        } else if let (Some(t0), Some(t1)) = (a.time_offset_ms, b.time_offset_ms) {
            let dur = t1.saturating_sub(t0);
            let spd = if dur > 0 {
                (dist_m / (dur as f64 / 1000.0)) as f32
            } else {
                0.0
            };
            (dur, spd)
        } else {
            let dur = ((dist_m / DEFAULT_FALLBACK_SPEED_MPS) * 1000.0).round() as u64;
            (dur, DEFAULT_FALLBACK_SPEED_MPS as f32)
        };

        let start_ms = cursor_ms;
        let end_ms = cursor_ms.saturating_add(seg_dur_ms);
        cursor_ms = end_ms;

        segments.push(Segment {
            start_ms,
            end_ms,
            a: idx,
            b: idx + 1,
            speed_mps: seg_speed_mps,
            bearing_deg,
        });
    }

    let total_ms = cursor_ms;
    let mut fixes = Vec::with_capacity((total_ms / step) as usize + 2);

    // 2. Sample along segments every `step` ms.
    let mut seg_idx = 0usize;
    let mut t_ms = 0u64;
    loop {
        while seg_idx + 1 < segments.len() && t_ms >= segments[seg_idx].end_ms {
            seg_idx += 1;
        }
        let seg = &segments[seg_idx];
        let wp_a = &waypoints[seg.a];
        let wp_b = &waypoints[seg.b];
        let seg_span = seg.end_ms.saturating_sub(seg.start_ms);
        let frac = if seg_span == 0 {
            1.0
        } else {
            ((t_ms.saturating_sub(seg.start_ms)) as f64 / (seg_span as f64)).clamp(0.0, 1.0)
        };

        let (lat, lon) = slerp_lat_lon(wp_a.lat, wp_a.lon, wp_b.lat, wp_b.lon, frac);
        let alt_a = wp_a.elevation_m.unwrap_or(0.0);
        let alt_b = wp_b.elevation_m.unwrap_or(0.0);
        let altitude_m = alt_a + (alt_b - alt_a) * frac;
        let bearing_deg = if frac < 1.0 {
            initial_bearing_deg(lat, lon, wp_b.lat, wp_b.lon)
        } else {
            seg.bearing_deg
        };

        fixes.push(GeoFix {
            lat,
            lon,
            altitude_m,
            bearing_deg,
            speed_mps: seg.speed_mps,
            offset_ms: t_ms,
        });

        if t_ms >= total_ms {
            break;
        }
        let next_t = t_ms.saturating_add(step);
        t_ms = next_t.min(total_ms);
    }

    fixes
}

/// Spherical linear interpolation (SLERP) along the great circle connecting two lat/lon points.
fn slerp_lat_lon(lat1: f64, lon1: f64, lat2: f64, lon2: f64, frac: f64) -> (f64, f64) {
    if frac <= 0.0 {
        return (lat1, lon1);
    }
    if frac >= 1.0 {
        return (lat2, lon2);
    }

    let (x1, y1, z1) = lat_lon_to_unit_xyz(lat1, lon1);
    let (x2, y2, z2) = lat_lon_to_unit_xyz(lat2, lon2);
    let dot = (x1 * x2 + y1 * y2 + z1 * z2).clamp(-1.0, 1.0);
    let omega = dot.acos();

    if omega < 1e-9 {
        return (lat1 + (lat2 - lat1) * frac, lon1 + (lon2 - lon1) * frac);
    }

    let sin_omega = omega.sin();
    let w1 = ((1.0 - frac) * omega).sin() / sin_omega;
    let w2 = (frac * omega).sin() / sin_omega;

    let x = w1 * x1 + w2 * x2;
    let y = w1 * y1 + w2 * y2;
    let z = w1 * z1 + w2 * z2;

    let lat = z.atan2((x * x + y * y).sqrt()).to_degrees();
    let lon = y.atan2(x).to_degrees();
    (lat, lon)
}

fn lat_lon_to_unit_xyz(lat_deg: f64, lon_deg: f64) -> (f64, f64, f64) {
    let lat = lat_deg.to_radians();
    let lon = lon_deg.to_radians();
    let cos_lat = lat.cos();
    (cos_lat * lon.cos(), cos_lat * lon.sin(), lat.sin())
}

fn validate_lat_lon(lat: f64, lon: f64) -> Result<(), MediaError> {
    if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
        return Err(MediaError::Route(format!(
            "latitude {lat} out of valid range [-90, 90]"
        )));
    }
    if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
        return Err(MediaError::Route(format!(
            "longitude {lon} out of valid range [-180, 180]"
        )));
    }
    Ok(())
}

/// Pure-Rust ISO-8601 / RFC 3339 timestamp parser (`YYYY-MM-DDTHH:MM:SS[.fff][Z|±HH:MM]`)
/// returning milliseconds since the Unix epoch.
fn parse_iso8601_utc_ms(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    if bytes.get(4) != Some(&b'-') {
        return None;
    }
    let month: i64 = s.get(5..7)?.parse().ok()?;
    if bytes.get(7) != Some(&b'-') {
        return None;
    }
    let day: i64 = s.get(8..10)?.parse().ok()?;
    if !matches!(bytes.get(10), Some(b'T' | b't' | b' ')) {
        return None;
    }
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    if bytes.get(13) != Some(&b':') {
        return None;
    }
    let minute: i64 = s.get(14..16)?.parse().ok()?;
    if bytes.get(16) != Some(&b':') {
        return None;
    }
    let second: i64 = s.get(17..19)?.parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    let mut rest = s.get(19..)?;
    let mut millis: i64 = 0;

    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        if digits_len > 0 {
            let frac_str = &after_dot[..digits_len];
            // Normalize fractional seconds to milliseconds (first 3 digits, right-padded with 0).
            let mut ms_val = 0i64;
            for i in 0..3 {
                let d = frac_str
                    .as_bytes()
                    .get(i)
                    .map(|b| i64::from(b - b'0'))
                    .unwrap_or(0);
                ms_val = ms_val * 10 + d;
            }
            millis = ms_val;
            rest = &after_dot[digits_len..];
        }
    }

    let tz_offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else if rest.starts_with('+') || rest.starts_with('-') {
        let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
        let tz = &rest[1..];
        let (tz_h, tz_m) = if let Some((h, m)) = tz.split_once(':') {
            (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
        } else if tz.len() == 4 {
            (tz[0..2].parse::<i64>().ok()?, tz[2..4].parse::<i64>().ok()?)
        } else {
            return None;
        };
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let total_secs = days * 86_400 + hour * 3600 + minute * 60 + second - tz_offset_secs;
    Some(total_secs * 1000 + millis)
}

/// Howard Hinnant's civil-date to Unix epoch days algorithm.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_gpx_extracts_trkpt_elevation_and_relative_times() {
        let gpx = r#"<?xml version="1.0" encoding="UTF-8"?>
<gpx version="1.1" creator="papz-test" xmlns="http://www.topografix.com/GPX/1/1">
  <trk>
    <trkseg>
      <trkpt lat="-33.8688" lon="151.2093">
        <ele>19.5</ele>
        <time>2026-06-01T10:00:00Z</time>
      </trkpt>
      <trkpt lat="-33.8678" lon="151.2093">
        <ele>21.0</ele>
        <time>2026-06-01T10:00:10.500Z</time>
      </trkpt>
    </trkseg>
  </trk>
</gpx>"#;

        let wps = parse_gpx(gpx).expect("parse gpx");
        assert_eq!(wps.len(), 2);
        assert!((wps[0].lat - (-33.8688)).abs() < 1e-6);
        assert!((wps[0].lon - 151.2093).abs() < 1e-6);
        assert_eq!(wps[0].elevation_m, Some(19.5));
        assert_eq!(wps[0].time_offset_ms, Some(0));
        assert_eq!(wps[1].time_offset_ms, Some(10_500));
    }

    #[test]
    fn parse_kml_extracts_lon_lat_alt_tuples() {
        let kml = r#"<?xml version="1.0" encoding="UTF-8"?>
<kml xmlns="http://www.opengis.net/kml/2.2">
  <Document>
    <Placemark>
      <LineString>
        <coordinates>
          151.2093,-33.8688,15.0
          144.9631,-37.8136,31.0
        </coordinates>
      </LineString>
    </Placemark>
  </Document>
</kml>"#;

        let wps = parse_kml(kml).expect("parse kml");
        assert_eq!(wps.len(), 2);
        assert!((wps[0].lat - (-33.8688)).abs() < 1e-6);
        assert!((wps[0].lon - 151.2093).abs() < 1e-6);
        assert_eq!(wps[0].elevation_m, Some(15.0));
        assert!((wps[1].lat - (-37.8136)).abs() < 1e-6);
        assert!((wps[1].lon - 144.9631).abs() < 1e-6);
        assert_eq!(wps[1].elevation_m, Some(31.0));
    }

    #[test]
    fn haversine_sydney_to_melbourne_and_cardinal_bearings() {
        // Sydney CBD -> Melbourne CBD is ~713.4 km great-circle distance.
        let dist_m = haversine_meters(-33.8688, 151.2093, -37.8136, 144.9631);
        assert!(
            (710_000.0..=717_000.0).contains(&dist_m),
            "unexpected Sydney->Melbourne distance: {dist_m} m"
        );

        let north = initial_bearing_deg(0.0, 0.0, 1.0, 0.0);
        let east = initial_bearing_deg(0.0, 0.0, 0.0, 1.0);
        let south = initial_bearing_deg(0.0, 0.0, -1.0, 0.0);
        let west = initial_bearing_deg(0.0, 0.0, 0.0, -1.0);
        assert!(north < 0.1 || north > 359.9, "north={north}");
        assert!((east - 90.0).abs() < 0.1, "east={east}");
        assert!((south - 180.0).abs() < 0.1, "south={south}");
        assert!((west - 270.0).abs() < 0.1, "west={west}");
    }

    #[test]
    fn interpolate_route_produces_monotonic_fixes_along_city_block() {
        // ~111.2m north along a city block at 10 m/s (~11.12s), sampled every 1000ms.
        let wps = vec![
            GeoWaypoint {
                lat: -33.8688,
                lon: 151.2093,
                elevation_m: Some(10.0),
                time_offset_ms: None,
            },
            GeoWaypoint {
                lat: -33.8678,
                lon: 151.2093,
                elevation_m: Some(20.0),
                time_offset_ms: None,
            },
        ];

        let fixes = interpolate_route(&wps, 10.0, 1000);
        assert!(fixes.len() >= 11, "expected >=11 fixes, got {}", fixes.len());
        assert_eq!(fixes.first().unwrap().offset_ms, 0);
        assert!((fixes.first().unwrap().lat - wps[0].lat).abs() < 1e-6);
        assert!((fixes.last().unwrap().lat - wps[1].lat).abs() < 1e-6);
        assert!((fixes.last().unwrap().altitude_m - 20.0).abs() < 1e-3);

        for pair in fixes.windows(2) {
            assert!(pair[1].offset_ms >= pair[0].offset_ms);
            assert!(pair[1].lat >= pair[0].lat);
        }
        assert!(fixes[0].bearing_deg < 1.0 || fixes[0].bearing_deg > 359.0);
    }

    #[test]
    fn parse_route_file_autodetects_by_extension_and_xml_root() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let path = dir.join(format!("papz-route-autodetect-{pid}.xml"));
        let kml = "<kml><Placemark><Point><coordinates>151.2,-33.8,5</coordinates></Point></Placemark></kml>";
        std::fs::write(&path, kml).expect("write temp kml");

        let parsed = parse_route_file(&path).expect("autodetect kml");
        let _ = std::fs::remove_file(&path);
        assert_eq!(parsed.len(), 1);
        assert!((parsed[0].lat - (-33.8)).abs() < 1e-6);
    }

    #[test]
    fn parse_gpx_supports_rtept_wpt_and_rejects_out_of_range_coords() {
        let rte = r#"<gpx><rte><rtept lat="10.0" lon="20.0"/><rtept lat="10.001" lon="20.0"/></rte></gpx>"#;
        assert_eq!(parse_gpx(rte).expect("parse rtept").len(), 2);

        let wpt = r#"<gpx><wpt lat="-33.8" lon="151.2"><ele>12</ele></wpt></gpx>"#;
        let parsed = parse_gpx(wpt).expect("parse wpt");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].elevation_m, Some(12.0));

        let bad = r#"<gpx><wpt lat="95.0" lon="0.0"/></gpx>"#;
        assert!(parse_gpx(bad).is_err());
    }
}
