//! QR codes: decoding an image (`QrDecoder`), as imported image files are read, and capturing the screens
//! for Scan QR code (`ScreenQr::ScanScreens`): X11 through the root window, Wayland through the desktop
//! portal's Screenshot, macOS through `screencapture`, Windows through PowerShell.

/// The texts of every QR code in an image file's bytes; `None` when the bytes are not an image.
pub fn decode_image(bytes: &[u8]) -> Option<Vec<String>> {
    let format = image::guess_format(bytes).ok()?;
    let img = image::load_from_memory_with_format(bytes, format).ok()?;
    Some(decode_luma(&img.to_luma8()))
}

/// `QrDecoder::decode` on a grey image: each code's text once, in the order found.
pub fn decode_luma(img: &image::GrayImage) -> Vec<String> {
    let mut prepared = rqrr::PreparedImage::prepare(img.clone());
    let mut out: Vec<String> = Vec::new();
    for grid in prepared.detect_grids() {
        if let Ok((_, text)) = grid.decode()
            && !text.is_empty()
            && !out.contains(&text)
        {
            out.push(text);
        }
    }
    out
}

/// Every screen as a grey image; an empty list when none could be captured.
pub async fn capture_screens() -> Vec<image::GrayImage> {
    #[cfg(target_os = "linux")]
    {
        let wayland = std::env::var("XDG_SESSION_TYPE").is_ok_and(|t| t == "wayland")
            || std::env::var("WAYLAND_DISPLAY").is_ok_and(|d| d.to_lowercase().contains("wayland"));
        if wayland {
            return portal_screenshot().await.into_iter().collect();
        }
        tokio::task::spawn_blocking(x11_screens)
            .await
            .unwrap_or_default()
    }
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(|| command_screenshot("screencapture", &["-x"]))
            .await
            .unwrap_or_default()
            .into_iter()
            .collect()
    }
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(windows_screenshot)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Vec::new()
    }
}

#[cfg(any(target_os = "macos", windows))]
fn temp_png() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("throne-qr-{}.png", std::process::id()))
}

#[cfg(target_os = "macos")]
fn command_screenshot(program: &str, args: &[&str]) -> Option<image::GrayImage> {
    let path = temp_png();
    let ok = std::process::Command::new(program)
        .args(args)
        .arg(&path)
        .status()
        .is_ok_and(|s| s.success());
    let img = ok
        .then(|| image::open(&path).ok())
        .flatten()
        .map(|i| i.to_luma8());
    let _ = std::fs::remove_file(&path);
    img
}

#[cfg(windows)]
fn windows_screenshot() -> Option<image::GrayImage> {
    use std::os::windows::process::CommandExt;
    let path = temp_png();
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; \
         $b=[System.Windows.Forms.SystemInformation]::VirtualScreen; \
         $bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height; \
         $g=[System.Drawing.Graphics]::FromImage($bmp); \
         $g.CopyFromScreen($b.Left,$b.Top,0,0,$bmp.Size); \
         $bmp.Save('{}',[System.Drawing.Imaging.ImageFormat]::Png)",
        path.display().to_string().replace('\'', "''")
    );
    let ok = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(0x0800_0000)
        .status()
        .is_ok_and(|s| s.success());
    let img = ok
        .then(|| image::open(&path).ok())
        .flatten()
        .map(|i| i.to_luma8());
    let _ = std::fs::remove_file(&path);
    img
}

/// `QScreen::grabWindow` on X11: each screen's root window.
#[cfg(target_os = "linux")]
fn x11_screens() -> Vec<image::GrayImage> {
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{ConnectionExt, ImageFormat};
    let Ok((conn, _)) = x11rb::connect(None) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for screen in &conn.setup().roots {
        let (w, h) = (screen.width_in_pixels, screen.height_in_pixels);
        let Ok(cookie) = conn.get_image(ImageFormat::Z_PIXMAP, screen.root, 0, 0, w, h, !0) else {
            continue;
        };
        let Ok(reply) = cookie.reply() else { continue };
        // 24/32-bit TrueColor: B, G, R, pad per pixel.
        if reply.depth < 24 || reply.data.len() < usize::from(w) * usize::from(h) * 4 {
            continue;
        }
        let img = image::GrayImage::from_fn(u32::from(w), u32::from(h), |x, y| {
            let i = (y as usize * usize::from(w) + x as usize) * 4;
            let (b, g, r) = (
                reply.data[i] as u32,
                reply.data[i + 1] as u32,
                reply.data[i + 2] as u32,
            );
            image::Luma([((r * 299 + g * 587 + b * 114) / 1000) as u8])
        });
        out.push(img);
    }
    out
}

/// The desktop portal's Screenshot (non-interactive), as 1.4.5 asks it under Wayland.
#[cfg(target_os = "linux")]
async fn portal_screenshot() -> Option<image::GrayImage> {
    use std::collections::HashMap;
    use zbus::zvariant::{OwnedValue, Value};
    let conn = zbus::Connection::session().await.ok()?;
    let token = format!("throne{}", std::process::id());
    let sender = conn
        .unique_name()?
        .trim_start_matches(':')
        .replace('.', "_");
    let request_path = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");
    // Listen before asking, so the answer cannot come first.
    let request = zbus::Proxy::new(
        &conn,
        "org.freedesktop.portal.Desktop",
        request_path.as_str(),
        "org.freedesktop.portal.Request",
    )
    .await
    .ok()?;
    let mut responses = request.receive_signal("Response").await.ok()?;
    let portal = zbus::Proxy::new(
        &conn,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Screenshot",
    )
    .await
    .ok()?;
    let mut options: HashMap<&str, Value> = HashMap::new();
    options.insert("handle_token", Value::from(token.as_str()));
    options.insert("interactive", Value::from(false));
    let _: zbus::zvariant::OwnedObjectPath =
        portal.call("Screenshot", &("", options)).await.ok()?;
    use futures_lite::StreamExt;
    let msg = tokio::time::timeout(std::time::Duration::from_secs(30), responses.next())
        .await
        .ok()??;
    let (status, results): (u32, HashMap<String, OwnedValue>) = msg.body().deserialize().ok()?;
    if status != 0 {
        return None;
    }
    let uri: String = results.get("uri")?.try_clone().ok()?.try_into().ok()?;
    let path = url::Url::parse(&uri).ok()?.to_file_path().ok()?;
    let img = image::open(&path).ok().map(|i| i.to_luma8());
    let _ = std::fs::remove_file(&path);
    img
}

#[cfg(test)]
mod tests {
    #[test]
    fn decodes_a_generated_code() {
        let qr = qrcodegen::QrCode::encode_text(
            "socks5://127.0.0.1:1080#qr",
            qrcodegen::QrCodeEcc::Medium,
        )
        .unwrap();
        let scale = 6;
        let border = 4;
        let size = (qr.size() + 2 * border) as u32 * scale;
        let img = image::GrayImage::from_fn(size, size, |x, y| {
            let mx = (x / scale) as i32 - border;
            let my = (y / scale) as i32 - border;
            image::Luma([if qr.get_module(mx, my) { 0 } else { 255 }])
        });
        let mut png = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        assert_eq!(
            super::decode_image(&png).unwrap(),
            ["socks5://127.0.0.1:1080#qr"]
        );
        assert!(super::decode_image(b"socks5://not an image").is_none());
    }
}
