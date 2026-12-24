use serde_json::{Value, json};
use speakeasy::windows::sessman::{GuiKey, Window, WndClass};
use speakeasy::windows::winemu::WindowsEmulator;
use speakeasy::winenv::defs::windows::user32::WNDCLASS;

use crate::Args;

fn parse_key(value: &Value) -> Option<GuiKey> {
    value.as_str().map(GuiKey::from).or_else(|| value.as_u64().map(GuiKey::from))
}

fn describe_key(key: &GuiKey) -> Value {
    match key {
        GuiKey::Atom(atom) => json!(atom),
        GuiKey::Name(name) => json!(name),
    }
}

pub fn run(emu: &mut WindowsEmulator, op: &str, args: Args) -> Value {
    let sessman = &mut emu.sessman;
    match op {
        "window" => {
            let window = Window {
                name: args.optional_text(0),
                class_name: parse_key(args.value(1)),
                ..Default::default()
            };
            if args.flag(2) {
                return json!(Window::new(&mut sessman.handles, window).borrow().get_handle());
            }
            json!(sessman.create_window(Window {
                style: 1,
                parent: 2,
                thread_id: 3,
                process_id: 4,
                ..window
            }))
        }
        "class" => {
            json!(sessman.create_window_class(WndClass::WNDCLASS(WNDCLASS::new(4)), args.optional_text(0)))
        }
        "get" => {
            let Some(window) = sessman.get_window(args.number(0)) else { return Value::Null };
            let window = window.borrow();
            let class_name = window.class_name.as_ref().map(describe_key);
            json!([window.name, class_name, window.style, window.parent, window.thread_id, window.process_id])
        }
        "get_class" => {
            let Some(class) = sessman.get_window_class(&parse_key(args.value(0)).unwrap()) else {
                return Value::Null;
            };
            let class = class.borrow();
            json!([class.get_handle(), class.name])
        }
        _ => {
            let (station, desktop) = (sessman.get_current_station(), sessman.get_current_desktop());
            let (station, desktop) = (station.borrow(), desktop.borrow());
            let desktops: Vec<_> = station
                .desktops
                .iter()
                .map(|(handle, desktop)| json!([handle, desktop.borrow().name]))
                .collect();
            let windows: Vec<_> = sessman
                .windows
                .iter()
                .map(|(key, window)| json!([describe_key(key), window.borrow().get_handle()]))
                .collect();
            json!([
                station.name,
                station.get_handle(),
                desktop.name,
                desktop.get_handle(),
                desktop.desktop_window.borrow().get_handle(),
                desktops,
                sessman.get_device_context(),
                windows,
            ])
        }
    }
}
