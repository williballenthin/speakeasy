//! The drives of the emulated system.
use crate::config::{DriveConfig, DriveType};
use crate::winenv::defs::enums::DRIVE_TYPE;

/// The drives of the config. Each drive has one volume.
#[derive(Clone, Debug, Default)]
pub struct DriveManager {
    pub drives: Vec<DriveConfig>,
    pub drive_letters: Vec<char>,
}

impl DriveManager {
    pub fn new(drives: Vec<DriveConfig>) -> Self {
        let drive_letters =
            drives.iter().filter_map(|drive| drive.root_path.as_ref()?.chars().next()).collect();
        Self { drives, drive_letters }
    }

    pub fn walk_drives(&self) -> &[DriveConfig] {
        &self.drives
    }

    /// Get the drive with the root path or, if the root path is empty, with the volume GUID path.
    pub fn get_drive(&self, root_path: &str, volume_guid_path: &str) -> Option<&DriveConfig> {
        self.drives.iter().find(|drive| {
            if root_path.is_empty() {
                !volume_guid_path.is_empty() && drive.volume_guid_path.as_deref() == Some(volume_guid_path)
            } else {
                drive.root_path.as_deref() == Some(root_path)
            }
        })
    }

    /// Get the value that GetDriveType returns for a root path.
    pub fn get_drive_type(&self, root_path: &str) -> u32 {
        let Some(drive) = self.get_drive(root_path, "") else { return DRIVE_TYPE::DRIVE_NO_ROOT_DIR };
        let name = drive.drive_type.map(DriveType::as_str);
        let member = DRIVE_TYPE::TABLE.members.iter().find(|(member, _)| Some(*member) == name);
        member.map_or(DRIVE_TYPE::DRIVE_UNKNOWN, |(_, value)| *value)
    }
}
