//! SMDH (icon + localized titles) parsing.
use base64::Engine;
use serde::Serialize;

pub const LANGUAGES: [&str; 12] = ["ja", "en", "fr", "de", "it", "es", "zh-Hans", "ko", "nl", "pt", "ru", "zh-Hant"];

#[derive(Clone, Debug, Serialize)]
pub struct AppTitle {
    pub lang: &'static str,
    pub short: String,
    pub long: String,
    pub publisher: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Smdh {
    pub titles: Vec<AppTitle>,
    pub regions: Vec<&'static str>,
    /// 48x48 icon as a `data:image/png;base64,...` URL.
    pub icon: Option<String>,
}

fn utf16(b: &[u8]) -> String {
    let v: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&v).trim().to_string()
}

pub fn parse(b: &[u8]) -> Option<Smdh> {
    if b.len() < 0x36C0 || &b[0..4] != b"SMDH" { return None; }
    let titles = (0..12)
        .map(|i| {
            let o = 8 + i * 0x200;
            AppTitle {
                lang: LANGUAGES[i],
                short: utf16(&b[o..o + 0x80]),
                long: utf16(&b[o + 0x80..o + 0x180]),
                publisher: utf16(&b[o + 0x180..o + 0x200]),
            }
        })
        .filter(|t| !t.short.is_empty())
        .collect();
    let mask = u32::from_le_bytes(b[0x2018..0x201C].try_into().unwrap());
    let names = ["JPN", "USA", "EUR", "AUS", "CHN", "KOR", "TWN"];
    let regions = if mask & 0x7F == 0x7F {
        vec!["Region free"]
    } else {
        names.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, n)| *n).collect()
    };
    Some(Smdh { titles, regions, icon: icon_png(&b[0x24C0..0x24C0 + 0x1200], 48) })
}

/// Decode a tiled RGB565 icon into a PNG data URL.
fn icon_png(data: &[u8], size: usize) -> Option<String> {
    let mut rgba = vec![0u8; size * size * 4];
    let mut i = 0;
    for ty in (0..size).step_by(8) {
        for tx in (0..size).step_by(8) {
            for k in 0..64usize {
                let x = (k & 1) | ((k >> 1) & 2) | ((k >> 2) & 4);
                let y = ((k >> 1) & 1) | ((k >> 2) & 2) | ((k >> 3) & 4);
                let p = u16::from_le_bytes([data[i], data[i + 1]]);
                i += 2;
                let o = ((ty + y) * size + tx + x) * 4;
                let r = ((p >> 11) & 0x1F) as u8;
                let g = ((p >> 5) & 0x3F) as u8;
                let bl = (p & 0x1F) as u8;
                rgba[o] = (r << 3) | (r >> 2);
                rgba[o + 1] = (g << 2) | (g >> 4);
                rgba[o + 2] = (bl << 3) | (bl >> 2);
                rgba[o + 3] = 255;
            }
        }
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, size as u32, size as u32);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().ok()?;
        w.write_image_data(&rgba).ok()?;
    }
    Some(format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(out)))
}
