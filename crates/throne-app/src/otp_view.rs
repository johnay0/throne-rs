//! The OTP manager's list (`OtpListWidget`): where a dragged entry lands and the order it leaves, and the
//! paths "From QR image file" reads (`importOtpFromFiles`).

/// `OtpItem`'s height in the window (`ui/otp_manager.slint`'s `row-height`).
pub const ROW_HEIGHT: f32 = 48.0;
/// `MAX_IMPORT_FILE_SIZE`.
pub const MAX_IMPORT_FILE_SIZE: u64 = 50 * 1024 * 1024;

/// `insertionRowAt`: the gap (0 above the first row … `count` below the last) the pointer is nearest to,
/// `y` being the pointer's offset in row `from`.
pub fn insertion_row(from: usize, y: f32, count: usize) -> usize {
    if count == 0 {
        return 0;
    }
    let pos = from as f32 * ROW_HEIGHT + y;
    if pos < 0.0 {
        return 0;
    }
    let row = (pos / ROW_HEIGHT).floor() as usize;
    if row >= count {
        return count;
    }
    if pos - row as f32 * ROW_HEIGHT > ROW_HEIGHT / 2.0 {
        row + 1
    } else {
        row
    }
}

/// `dropEvent`: the row the entry moves to, `None` when it stays.
pub fn drop_target(from: usize, y: f32, count: usize) -> Option<usize> {
    let mut to = insertion_row(from, y, count);
    // Lifting the row out shifts everything below it up by one.
    if from < to {
        to -= 1;
    }
    to = to.min(count.saturating_sub(1));
    (from < count && from != to).then_some(to)
}

/// `moveOtpProfile`: the ids in their new order.
pub fn moved(ids: &[i64], from: usize, to: usize) -> Vec<i64> {
    let mut ids = ids.to_vec();
    if from < ids.len() && to < ids.len() {
        let id = ids.remove(from);
        ids.insert(to, id);
    }
    ids
}

/// One file of "From QR image file": the texts its QR codes hold, or the file's text, or why it was skipped.
pub fn read_import_file(path: &std::path::Path) -> Result<Vec<String>, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let meta = std::fs::metadata(path).map_err(|_| format!("{name}: cannot be opened"))?;
    if meta.len() > MAX_IMPORT_FILE_SIZE {
        return Err(format!("{name}: larger than 50 MB, skipped"));
    }
    let bytes = std::fs::read(path).map_err(|_| format!("{name}: cannot be opened"))?;
    // By content, so a QR screenshot saved without a suffix still decodes.
    match crate::qr_scan::decode_image(&bytes) {
        Some(texts) if texts.is_empty() => Err(format!("{name}: no QR code found")),
        Some(texts) => Ok(texts.into_iter().map(|t| t.trim().to_owned()).collect()),
        None => Ok(vec![String::from_utf8_lossy(&bytes).into_owned()]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops() {
        // Let go over the lower half of the next row: below it.
        assert_eq!(insertion_row(0, 48.0 + 30.0, 3), 2);
        assert_eq!(drop_target(0, 48.0 + 30.0, 3), Some(1));
        // Barely moved: stays.
        assert_eq!(drop_target(1, 20.0, 3), None);
        assert_eq!(drop_target(1, 30.0, 3), None);
        // Above everything, below everything.
        assert_eq!(drop_target(2, -500.0, 3), Some(0));
        assert_eq!(drop_target(0, 900.0, 3), Some(2));
        assert_eq!(moved(&[1, 2, 3], 2, 0), [3, 1, 2]);
        assert_eq!(moved(&[1, 2, 3], 0, 2), [2, 3, 1]);
    }

    #[test]
    fn import_files() {
        let dir = std::env::temp_dir().join(format!("throne-otp-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let text = dir.join("export.json");
        std::fs::write(&text, "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(
            read_import_file(&text).unwrap(),
            ["otpauth://totp/a?secret=JBSWY3DPEHPK3PXP"]
        );
        assert_eq!(
            read_import_file(&dir.join("gone.png")).unwrap_err(),
            "gone.png: cannot be opened"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
