use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::io::Cursor;

// Independent service boundary: accept only bounded raster PNGs, never external
// URLs or SVG. Decode with strict dimensions before a value reaches storage.
pub(crate) fn validate(value: Option<&str>) -> Result<()> {
    let Some(value) = value else {
        return Ok(());
    };
    if value.len() > 44_000 {
        bail!("图片过大");
    }
    let encoded = value
        .strip_prefix("data:image/png;base64,")
        .context("图片格式不正确")?;
    let bytes = STANDARD.decode(encoded).context("图片编码不正确")?;
    if bytes.len() > 32 * 1024 {
        bail!("图片过大");
    }
    let mut reader = image::ImageReader::with_format(Cursor::new(bytes), image::ImageFormat::Png);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(128);
    limits.max_image_height = Some(128);
    limits.max_alloc = Some(2 * 1024 * 1024);
    reader.limits(limits);
    reader.decode().context("图片内容不正确")?;
    Ok(())
}
