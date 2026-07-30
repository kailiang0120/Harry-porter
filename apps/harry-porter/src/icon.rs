use tray_icon::{BadIcon, Icon};

const ICON_SIZE: u32 = 32;

pub fn harry_porter_icon() -> Result<Icon, BadIcon> {
    let mut rgba = vec![0; (ICON_SIZE * ICON_SIZE * 4) as usize];
    for y in 0..ICON_SIZE {
        for x in 0..ICON_SIZE {
            let dx = i64::from(x) - 16;
            let dy = i64::from(y) - 16;
            if dx * dx + dy * dy <= 15 * 15 {
                set_pixel(&mut rgba, x, y, [17, 32, 63, 255]);
            }
        }
    }

    // A high-contrast port-shaped "P" remains recognizable at tray size.
    fill_rect(&mut rgba, 8, 7, 4, 19, [247, 190, 95, 255]);
    fill_rect(&mut rgba, 11, 7, 10, 4, [247, 190, 95, 255]);
    fill_rect(&mut rgba, 19, 9, 4, 8, [247, 190, 95, 255]);
    fill_rect(&mut rgba, 11, 15, 10, 4, [247, 190, 95, 255]);

    Icon::from_rgba(rgba, ICON_SIZE, ICON_SIZE)
}

fn fill_rect(rgba: &mut [u8], left: u32, top: u32, width: u32, height: u32, color: [u8; 4]) {
    for y in top..top.saturating_add(height).min(ICON_SIZE) {
        for x in left..left.saturating_add(width).min(ICON_SIZE) {
            set_pixel(rgba, x, y, color);
        }
    }
}

fn set_pixel(rgba: &mut [u8], x: u32, y: u32, color: [u8; 4]) {
    let offset = ((y * ICON_SIZE + x) * 4) as usize;
    if let Some(pixel) = rgba.get_mut(offset..offset + 4) {
        pixel.copy_from_slice(&color);
    }
}

#[cfg(test)]
mod tests {
    use super::harry_porter_icon;

    #[test]
    fn generated_icon_has_valid_dimensions() {
        assert!(harry_porter_icon().is_ok());
    }
}
