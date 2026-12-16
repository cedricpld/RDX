use std::io::Write;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.svg");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let svg_data = std::fs::read("assets/icon.svg").expect("read assets/icon.svg");
    let opt = resvg::usvg::Options::default();
    let tree = resvg::usvg::Tree::from_data(&svg_data, &opt).expect("parse icon.svg");

    // Generate multi-size ICO (16, 32, 48, 256) with raw BGRA BMP entries / PNG
    let sizes = [16u32, 32, 48, 256];
    let mut images: Vec<(u32, Vec<u8>)> = Vec::new();
    for &sz in &sizes {
        let mut pix = resvg::tiny_skia::Pixmap::new(sz, sz).unwrap();
        let sx = sz as f32 / tree.size().width();
        let sy = sz as f32 / tree.size().height();
        resvg::render(&tree, resvg::tiny_skia::Transform::from_scale(sx, sy), &mut pix.as_mut());
        images.push((sz, make_ico_dib(sz, pix.data())));
    }

    let ico_path = out_dir.join("rdx.ico");
    let mut ico = Vec::new();
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type = ICO
    ico.extend_from_slice(&(images.len() as u16).to_le_bytes());

    let mut offset = 6 + (images.len() * 16) as u32;
    for (sz, data) in &images {
        ico.push(if *sz >= 256 { 0 } else { *sz as u8 });
        ico.push(if *sz >= 256 { 0 } else { *sz as u8 });
        ico.push(0); // palette
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // bpp
        ico.extend_from_slice(&(data.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in &images {
        ico.extend_from_slice(data);
    }
    std::fs::write(&ico_path, ico).unwrap();

    // Embed icon into Windows PE executable via windres (GNU) if available
    let rc_path = out_dir.join("rdx.rc");
    let obj_path = out_dir.join("rdx_res.o");
    let ico_escaped = ico_path.to_string_lossy().replace('\\', "/");
    let mut f = std::fs::File::create(&rc_path).unwrap();
    writeln!(f, "1 ICON \"{ico_escaped}\"").unwrap();
    drop(f);

    if let Ok(st) = std::process::Command::new("windres")
        .args([rc_path.to_str().unwrap(), "-O", "coff", "-o", obj_path.to_str().unwrap()])
        .status()
    {
        if st.success() {
            println!("cargo:rustc-link-arg-bin=remdx={}", obj_path.display());
        }
    }
}

/// Converts straight/premultiplied RGBA to bottom-up 32-bit BGRA DIB + AND mask for Win32 ICO.
fn make_ico_dib(sz: u32, rgba: &[u8]) -> Vec<u8> {
    let and_row = ((sz + 31) / 32) * 4;
    let xor_len = sz * sz * 4;
    let and_len = and_row * sz;
    let mut dib = Vec::with_capacity((40 + xor_len + and_len) as usize);
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(sz as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&((sz * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression
    dib.extend_from_slice(&xor_len.to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&[0u8; 16]); // pels/clr

    for y in (0..sz).rev() {
        for x in 0..sz {
            let i = ((y * sz + x) * 4) as usize;
            let (r, g, b, a) = (rgba[i], rgba[i + 1], rgba[i + 2], rgba[i + 3]);
            // Un-premultiply tiny-skia premultiplied alpha
            let (ur, ug, ub) = if a > 0 {
                (
                    ((r as u32 * 255) / a as u32).min(255) as u8,
                    ((g as u32 * 255) / a as u32).min(255) as u8,
                    ((b as u32 * 255) / a as u32).min(255) as u8,
                )
            } else {
                (0, 0, 0)
            };
            dib.extend_from_slice(&[ub, ug, ur, a]);
        }
    }
    dib.resize(dib.len() + and_len as usize, 0);
    dib
}
