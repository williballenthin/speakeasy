//! The archive writer gives the same bytes as Python's zipfile, except the times. See archive/generate.py.
use speakeasy::archive::ZipWriter;

/// Clear the time and the date of each local header and each central directory entry.
fn clear_times(mut data: Vec<u8>) -> Vec<u8> {
    for (signature, offset) in [(b"PK\x03\x04", 10), (b"PK\x01\x02", 12)] {
        for start in 0..data.len() - signature.len() {
            if data[start..].starts_with(signature) {
                data[start + offset..start + offset + 4].fill(0);
            }
        }
    }
    data
}

#[test]
fn an_archive_has_the_layout_of_the_reference() {
    let all_bytes: Vec<u8> = (0..=255).collect();
    let files: [(&str, &[u8]); 5] = [
        ("out.txt", &b"data".repeat(100)),
        ("empty", b""),
        ("dir/\u{e9}\u{4e2d}.bin", &all_bytes),
        ("C\\x:y", b"x"),
        ("out.txt", b"second"),
    ];
    let mut writer = ZipWriter::new();
    for (name, data) in files {
        writer.write_file(name, data).unwrap();
    }
    let expected = include_bytes!("archive/files.zip").to_vec();
    assert_eq!(clear_times(writer.finish().unwrap()), clear_times(expected));
}
