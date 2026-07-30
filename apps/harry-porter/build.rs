use std::error::Error;
use std::path::Path;

const ICON_SIZE: u32 = 32;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }

    let output_directory = std::env::var_os("OUT_DIR").ok_or("Cargo did not provide OUT_DIR")?;
    let icon_path = Path::new(&output_directory).join("harry-porter.ico");
    std::fs::write(&icon_path, windows_icon())?;

    let mut resource = winresource::WindowsResource::new();
    resource.set_icon(&icon_path.to_string_lossy());
    resource.compile()?;
    Ok(())
}

fn windows_icon() -> Vec<u8> {
    const HEADER_BYTES: u32 = 40;
    const PIXEL_BYTES: u32 = ICON_SIZE * ICON_SIZE * 4;
    const MASK_ROW_BYTES: u32 = ICON_SIZE.div_ceil(32) * 4;
    const MASK_BYTES: u32 = MASK_ROW_BYTES * ICON_SIZE;
    const IMAGE_BYTES: u32 = HEADER_BYTES + PIXEL_BYTES + MASK_BYTES;
    const IMAGE_OFFSET: u32 = 6 + 16;

    let mut bytes = Vec::with_capacity((IMAGE_OFFSET + IMAGE_BYTES) as usize);

    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 1);
    push_u16(&mut bytes, 1);
    bytes.extend_from_slice(&[ICON_SIZE as u8, ICON_SIZE as u8, 0, 0]);
    push_u16(&mut bytes, 1);
    push_u16(&mut bytes, 32);
    push_u32(&mut bytes, IMAGE_BYTES);
    push_u32(&mut bytes, IMAGE_OFFSET);

    push_u32(&mut bytes, HEADER_BYTES);
    push_i32(&mut bytes, ICON_SIZE as i32);
    push_i32(&mut bytes, (ICON_SIZE * 2) as i32);
    push_u16(&mut bytes, 1);
    push_u16(&mut bytes, 32);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, PIXEL_BYTES + MASK_BYTES);
    push_i32(&mut bytes, 0);
    push_i32(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 0);

    for y in (0..ICON_SIZE).rev() {
        for x in 0..ICON_SIZE {
            let [red, green, blue, alpha] = icon_pixel(x, y);
            bytes.extend_from_slice(&[blue, green, red, alpha]);
        }
    }
    bytes.resize((IMAGE_OFFSET + IMAGE_BYTES) as usize, 0);
    bytes
}

fn icon_pixel(x: u32, y: u32) -> [u8; 4] {
    let dx = i64::from(x) - 16;
    let dy = i64::from(y) - 16;
    let background = if dx * dx + dy * dy <= 15 * 15 {
        [17, 32, 63, 255]
    } else {
        [0, 0, 0, 0]
    };
    let gold = [247, 190, 95, 255];
    if (8..12).contains(&x) && (7..26).contains(&y)
        || (11..21).contains(&x) && (7..11).contains(&y)
        || (19..23).contains(&x) && (9..17).contains(&y)
        || (11..21).contains(&x) && (15..19).contains(&y)
    {
        gold
    } else {
        background
    }
}

fn push_u16(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn push_i32(bytes: &mut Vec<u8>, value: i32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}
