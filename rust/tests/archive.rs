use std::io::{Cursor, Read};

use speakeasy::archive::ZipWriter;
use zip::ZipArchive;

#[test]
fn an_archive_keeps_the_names_and_the_contents() {
    let all_bytes: Vec<u8> = (0..=255).collect();
    let files: [(&str, &[u8]); 4] = [
        ("out.txt", &b"data".repeat(100)),
        ("empty", b""),
        ("dir/\u{e9}\u{4e2d}.bin", &all_bytes),
        ("C\\x:y", b"x"),
    ];
    let mut writer = ZipWriter::new();
    for (name, data) in files {
        writer.write_file(name, data).unwrap();
    }
    let mut archive = ZipArchive::new(Cursor::new(writer.finish().unwrap())).unwrap();
    assert_eq!(archive.len(), files.len());
    for (index, (name, data)) in files.into_iter().enumerate() {
        let mut file = archive.by_index(index).unwrap();
        let mut content = Vec::new();
        file.read_to_end(&mut content).unwrap();
        assert_eq!((file.name().unwrap().as_ref(), content.as_slice()), (name, data));
    }
}
