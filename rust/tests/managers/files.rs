use serde_json::{Value, json};
use speakeasy::errors::Result;
use speakeasy::shared::Shared;
use speakeasy::windows::fileman::{
    File, FileKind, FileManager, OpenOptions, get_object_name_key, get_path_key, is_null_device,
};
use speakeasy::windows::winemu::WindowsEmulator;

use crate::Args;

fn describe(file: Option<Shared<File>>) -> Value {
    let Some(file) = file else { return Value::Null };
    let file = file.borrow();
    let kind = match file.kind {
        FileKind::File => "File",
        FileKind::NullDevice => "NullDevice",
        FileKind::Pipe(_) => "Pipe",
    };
    json!([
        kind,
        file.path,
        file.tell(),
        file.bytes_written,
        file.is_dir,
        file.append,
        file.origin.is_some(),
        file.config.is_some(),
    ])
}

pub fn run(emu: &mut WindowsEmulator, op: &str, args: Args) -> Result<Value> {
    Ok(match op {
        "open" => {
            let options = OpenOptions {
                create: args.flag(1),
                truncate: args.flag(2),
                disposition: vec!["d".to_string()],
                access: vec!["a".to_string(), "b".to_string()],
            };
            json!(FileManager::file_open(emu, args.text(0), options)?)
        }
        "read" | "write" | "seek" | "append" | "clear" => {
            let Some(file) = emu.get_handle_object::<Shared<File>>(args.number(0)) else {
                return Ok(Value::Null);
            };
            match op {
                "read" => return Ok(json!(FileManager::read_file(emu, &file, args.signed(1) as u64, 7)?)),
                "write" => FileManager::write_file(emu, &file, &args.bytes(1), 9, args.flag(2))?,
                "seek" => {
                    let start = match args.number(2) {
                        1 => file.borrow().tell(),
                        2 => file.borrow_mut().get_size()?,
                        _ => 0,
                    };
                    file.borrow_mut().seek(start.saturating_add_signed(args.signed(1)));
                }
                "append" => {
                    let append = file.borrow().append;
                    file.borrow_mut().append = !append;
                }
                _ => file.borrow_mut().remove_data()?,
            }
            describe(Some(file))
        }
        "size" => json!(FileManager::get_file_size(emu, args.text(0))?),
        "delete" => json!(FileManager::delete_file(emu, args.text(0))?),
        "copy" => describe(FileManager::copy_file(emu, args.text(0), args.text(1))?),
        "move" => describe(FileManager::move_file(emu, args.text(0), args.text(1))?),
        "exists" => json!([
            FileManager::does_file_exist(emu, args.text(0)),
            FileManager::does_file_exist_by_path(emu, args.text(0)),
            emu.fileman.get_full_path(args.text(0)),
        ]),
        "mkdir" => json!(FileManager::create_directory(emu, args.text(0))?),
        "rmdir" => json!(FileManager::remove_directory(emu, args.text(0))?),
        "is_dir" => json!(emu.fileman.is_directory(args.text(0))),
        "find" => json!(emu.fileman.find_matching_entries(args.text(0))),
        "pipe" => json!(FileManager::pipe_open(emu, args.text(0), 1, 2, 3, 4)),
        "open_pipe" => {
            json!(FileManager::open_named_pipe(emu, args.text(0), vec!["d".to_string()], Vec::new())?)
        }
        "map" => {
            let name = args.optional_text(1);
            let Some(handle) = FileManager::file_create_mapping(emu, args.number(0), name, 0x1000, 4) else {
                return Ok(Value::Null);
            };
            let mapping = FileManager::get_mapping(emu, handle).unwrap();
            mapping.borrow_mut().add_view(handle * 0x1000, 1, 2, 3);
            let is_found = emu.fileman.get_mapping_from_addr(handle * 0x1000).as_ref() == Some(&mapping);
            let backed_file = mapping.borrow().backed_file.clone();
            json!([handle, is_found, describe(backed_file)])
        }
        "open_map" => json!(FileManager::open_mapping(emu, args.text(0))),
        "download" => json!(FileManager::record_download(emu, args.text(0))?),
        "dropped" => {
            let mut dropped = Vec::new();
            for file in emu.fileman.get_dropped_files()? {
                let mut file = file.borrow_mut();
                dropped.push(json!([file.path.clone(), file.get_hash()?, file.get_size()?]));
            }
            json!(dropped)
        }
        "close" => json!(emu.close_handle(args.number(0))),
        "path_info" => {
            let path = args.text(0);
            json!([is_null_device(path), get_path_key(path), get_object_name_key(path)])
        }
        _ => {
            let handle = args.number(0);
            let (file, pipe) = (FileManager::get_file(emu, handle), FileManager::get_pipe(emu, handle));
            let contents =
                file.clone().or(pipe.clone()).map(|file| file.borrow_mut().get_contents()).transpose()?;
            let has_object = FileManager::get_object_from_handle(emu, handle).is_some();
            json!([describe(file), describe(pipe), contents, has_object])
        }
    })
}
