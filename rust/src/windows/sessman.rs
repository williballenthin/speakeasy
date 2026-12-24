//! The user interface objects: sessions, window stations, desktops, windows and window classes.
use indexmap::IndexMap;

use crate::shared::Shared;
use crate::windows::handles::HandleTable;
use crate::windows::objman::HandleAllocator;
use crate::winenv::defs::windows::user32::{WNDCLASS, WNDCLASSEX};

/// An object of a USER handle.
#[derive(Clone, Debug, PartialEq)]
pub enum GuiObject {
    Session(Shared<Session>),
    Station(Shared<Station>),
    Desktop(Shared<Desktop>),
    Window(Shared<Window>),
    WindowClass(Shared<WindowClass>),
}

macro_rules! impl_gui_object {
    ($($type:ident),+) => {$(
        impl TryFrom<GuiObject> for Shared<$type> {
            type Error = ();

            fn try_from(object: GuiObject) -> Result<Self, ()> {
                if let GuiObject::$type(object) = object { Ok(object) } else { Err(()) }
            }
        }

        impl $type {
            pub fn get_handle(&self) -> u64 {
                self.handle
            }

            /// Share the object and open its handle.
            fn open(self, handles: &mut HandleTable<GuiObject>) -> Shared<Self> {
                let object = Shared::new(self);
                object.borrow_mut().handle = handles.new_handle(GuiObject::$type(object.clone()));
                object
            }
        }
    )+};
}

impl_gui_object!(Session, Station, Desktop, Window, WindowClass);

/// A handle or atom, or a name. Windows, window classes and window properties have both kinds of keys.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum GuiKey {
    Atom(u64),
    Name(String),
}

impl From<u64> for GuiKey {
    fn from(atom: u64) -> Self {
        Self::Atom(atom)
    }
}

impl From<&str> for GuiKey {
    fn from(name: &str) -> Self {
        Self::Name(name.to_string())
    }
}

/// A Windows session.
#[derive(Debug)]
pub struct Session {
    pub handle: u64,
    pub id: u32,
    pub stations: IndexMap<u64, Shared<Station>>,
}

impl Session {
    pub fn new(handles: &mut HandleTable<GuiObject>, id: u32) -> Shared<Self> {
        Self { handle: 0, id, stations: IndexMap::new() }.open(handles)
    }

    pub fn new_station(&mut self, handles: &mut HandleTable<GuiObject>, name: &str) -> Shared<Station> {
        let station = Station::new(handles, name);
        self.stations.insert(station.borrow().handle, station.clone());
        station
    }
}

/// A window station.
#[derive(Debug)]
pub struct Station {
    pub handle: u64,
    pub name: String,
    pub desktops: IndexMap<u64, Shared<Desktop>>,
}

impl Station {
    pub fn new(handles: &mut HandleTable<GuiObject>, name: &str) -> Shared<Self> {
        Self { handle: 0, name: name.to_string(), desktops: IndexMap::new() }.open(handles)
    }

    pub fn new_desktop(&mut self, handles: &mut HandleTable<GuiObject>, name: &str) -> Shared<Desktop> {
        let desktop = Desktop::new(handles, name);
        self.desktops.insert(desktop.borrow().handle, desktop.clone());
        desktop
    }
}

/// A desktop.
///
/// The windows of all desktops are in the one window store of the session manager. The desktop window is not in the
/// store, because EnumWindows does not give it.
#[derive(Debug)]
pub struct Desktop {
    pub handle: u64,
    pub desktop_window: Shared<Window>,
    pub name: String,
}

impl Desktop {
    pub fn new(handles: &mut HandleTable<GuiObject>, name: &str) -> Shared<Self> {
        let desktop_window = Shared::new(Window::default());
        let desktop =
            Self { handle: 0, desktop_window: desktop_window.clone(), name: name.to_string() }.open(handles);
        desktop_window.borrow_mut().handle = handles.new_handle(GuiObject::Window(desktop_window.clone()));
        desktop
    }
}

/// A column of a list view control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListViewColumn {
    pub fmt: i32,
    pub cx: i32,
    pub text: String,
    pub sub_item: i32,
}

/// A GUI window.
#[derive(Clone, Debug, Default)]
pub struct Window {
    pub handle: u64,
    pub name: Option<String>,
    /// The name or the atom of the window class.
    pub class_name: Option<GuiKey>,
    pub style: u64,
    pub parent: u64,
    pub thread_id: u32,
    pub process_id: u32,
    pub props: IndexMap<GuiKey, u64>,
    pub lv_columns: Vec<ListViewColumn>,
}

impl Window {
    /// Open a window that is not in the window store. The handle of `window` has no effect.
    pub fn new(handles: &mut HandleTable<GuiObject>, window: Window) -> Shared<Self> {
        window.open(handles)
    }
}

/// The struct that registers a window class.
#[derive(Clone, Debug, PartialEq)]
pub enum WndClass {
    WNDCLASS(WNDCLASS),
    WNDCLASSEX(WNDCLASSEX),
}

impl WndClass {
    #[allow(non_snake_case)]
    pub fn lpfnWndProc(&self) -> u64 {
        match self {
            Self::WNDCLASS(class) => class.lpfnWndProc,
            Self::WNDCLASSEX(class) => class.lpfnWndProc,
        }
    }
}

/// A GUI window class.
#[derive(Debug)]
pub struct WindowClass {
    pub handle: u64,
    pub wclass: WndClass,
    pub name: Option<String>,
}

impl WindowClass {
    pub fn new(handles: &mut HandleTable<GuiObject>, wclass: WndClass, name: Option<String>) -> Shared<Self> {
        Self { handle: 0, wclass, name }.open(handles)
    }
}

/// The sessions, window stations, desktops, windows and window classes of the emulator.
///
/// USER objects, such as windows, desktops and window classes, belong to the session on Windows, not to a process, so
/// their handles are in a table of the manager.
#[derive(Debug)]
pub struct SessionManager {
    pub handles: HandleTable<GuiObject>,
    pub sessions: IndexMap<u32, Shared<Session>>,
    /// The window classes by atom and by name.
    pub window_classes: IndexMap<GuiKey, Shared<WindowClass>>,
    /// The windows by handle and by name.
    pub windows: IndexMap<GuiKey, Shared<Window>>,
    pub curr_session: Shared<Session>,
    pub curr_station: Shared<Station>,
    pub curr_desktop: Shared<Desktop>,
    pub dev_ctx: u64,
}

impl SessionManager {
    pub fn new(allocator: &HandleAllocator) -> Self {
        let mut handles = HandleTable::new(allocator.clone());
        let dev_ctx = allocator.allocate_handle();
        let session = Session::new(&mut handles, 0);
        let station = session.borrow_mut().new_station(&mut handles, "WinSta0");
        station.borrow_mut().new_desktop(&mut handles, "Winlogon");
        let default = station.borrow_mut().new_desktop(&mut handles, "Default");
        station.borrow_mut().new_desktop(&mut handles, "Disconnect");
        Self {
            handles,
            sessions: IndexMap::new(),
            window_classes: IndexMap::new(),
            windows: IndexMap::new(),
            curr_session: session,
            curr_station: station,
            curr_desktop: default,
            dev_ctx,
        }
    }

    /// Add a window class and return its atom.
    pub fn create_window_class(&mut self, wclass: WndClass, class_name: Option<String>) -> u64 {
        let class = WindowClass::new(&mut self.handles, wclass, class_name.clone());
        let atom = class.borrow().handle;
        self.window_classes.insert(GuiKey::Atom(atom), class.clone());
        if let Some(name) = class_name.filter(|name| !name.is_empty()) {
            self.window_classes.insert(GuiKey::Name(name), class);
        }
        atom
    }

    /// Open a window that is not in the window store, for example a dialog. EnumWindows does not give it.
    pub fn open_window(&mut self, window: Window) -> Shared<Window> {
        Window::new(&mut self.handles, window)
    }

    /// Add a window to the window store and return its handle. The handle of `window` has no effect.
    pub fn create_window(&mut self, window: Window) -> u64 {
        let name = window.name.clone();
        let window = Window::new(&mut self.handles, window);
        let handle = window.borrow().handle;
        self.windows.insert(GuiKey::Atom(handle), window.clone());
        if let Some(name) = name.filter(|name| !name.is_empty()) {
            self.windows.insert(GuiKey::Name(name), window);
        }
        handle
    }

    pub fn get_window_class(&self, atom: &GuiKey) -> Option<Shared<WindowClass>> {
        self.window_classes.get(atom).cloned()
    }

    /// Get the window of a window handle.
    pub fn get_window(&self, handle: u64) -> Option<Shared<Window>> {
        self.handles.get_as(handle)
    }

    pub fn get_device_context(&self) -> u64 {
        self.dev_ctx
    }

    pub fn get_current_desktop(&self) -> Shared<Desktop> {
        self.curr_desktop.clone()
    }

    pub fn get_current_station(&self) -> Shared<Station> {
        self.curr_station.clone()
    }
}
