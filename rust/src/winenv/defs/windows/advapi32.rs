use crate::{
    emu_struct,
    emu_struct::Ptr,
    winenv::defs::enums::{ENUM_SERVICE_TYPE, SERVICE_STATUS_CURRENT_STATE},
};

pub const NTE_BAD_KEY: u32 = 0x80090003;
pub const NTE_BAD_LEN: u32 = 0x80090004;
pub const NTE_BAD_DATA: u32 = 0x80090005;
pub const NTE_BAD_ALGID: u32 = 0x80090008;
pub const NTE_BAD_FLAGS: u32 = 0x80090009;
pub const NTE_BAD_TYPE: u32 = 0x8009000a;
pub const NTE_BAD_KEY_STATE: u32 = 0x8009000b;
pub const NTE_BAD_PUBLIC_KEY: u32 = 0x80090015;
pub const NTE_INVALID_HANDLE: u32 = 0x80090026;

pub const PROV_RSA_FULL: u32 = 1;
pub const PROV_RSA_AES: u32 = 24;

pub const CALG_RSA_SIGN: u32 = 0x2400;
pub const CALG_AES_128: u32 = 0x660e;
pub const CALG_AES_192: u32 = 0x660f;
pub const CALG_AES_256: u32 = 0x6610;
pub const CALG_RC4: u32 = 0x6801;
pub const CALG_RSA_KEYX: u32 = 0xa400;

pub const CRYPT_EXPORTABLE: u32 = 0x1;
pub const CRYPT_NO_SALT: u32 = 0x10;

pub const SIMPLEBLOB: u32 = 0x1;
pub const PUBLICKEYBLOB: u32 = 0x6;
pub const PLAINTEXTKEYBLOB: u32 = 0x8;
pub const CUR_BLOB_VERSION: u32 = 2;
pub const RSA1: u32 = 0x31415352;

pub const KP_IV: u32 = 1;
pub const KP_PADDING: u32 = 3;
pub const KP_MODE: u32 = 4;

pub const CRYPT_MODE_CBC: u32 = 1;
pub const CRYPT_MODE_ECB: u32 = 2;
pub const CRYPT_MODE_CFB: u32 = 4;

pub const PKCS5_PADDING: u32 = 1;

pub const HP_HASHVAL: u32 = 2;
pub const HP_HASHSIZE: u32 = 4;

pub const SERVICE_ACCEPT_STOP: u32 = 0x1;

const SHARE_PROCESS: u32 = ENUM_SERVICE_TYPE::SERVICE_WIN32_SHARE_PROCESS;
const OWN_PROCESS: u32 = ENUM_SERVICE_TYPE::SERVICE_WIN32_OWN_PROCESS;
const RUNNING: u32 = SERVICE_STATUS_CURRENT_STATE::SERVICE_RUNNING;
const STOPPED: u32 = SERVICE_STATUS_CURRENT_STATE::SERVICE_STOPPED;

// Win32 services of a Windows installation, which EnumServicesStatus reports and OpenService opens: (name, display name, type, state)
pub const EMULATED_SERVICES: &[(&str, &str, u32, u32)] = &[
    ("Dhcp", "DHCP Client", SHARE_PROCESS, RUNNING),
    ("Dnscache", "DNS Client", SHARE_PROCESS, RUNNING),
    ("EventLog", "Windows Event Log", SHARE_PROCESS, RUNNING),
    ("LanmanServer", "Server", SHARE_PROCESS, RUNNING),
    ("LanmanWorkstation", "Workstation", SHARE_PROCESS, RUNNING),
    ("Schedule", "Task Scheduler", SHARE_PROCESS, RUNNING),
    ("Winmgmt", "Windows Management Instrumentation", SHARE_PROCESS, RUNNING),
    ("BFE", "Base Filtering Engine", SHARE_PROCESS, RUNNING),
    ("BITS", "Background Intelligent Transfer Service", SHARE_PROCESS, RUNNING),
    ("CertPropSvc", "Certificate Propagation", SHARE_PROCESS, RUNNING),
    ("CryptSvc", "Cryptographic Services", SHARE_PROCESS, RUNNING),
    ("EventSystem", "COM+ Event System", SHARE_PROCESS, RUNNING),
    ("gpsvc", "Group Policy Client", SHARE_PROCESS, RUNNING),
    ("iphlpsvc", "IP Helper", SHARE_PROCESS, RUNNING),
    ("MpsSvc", "Windows Firewall", SHARE_PROCESS, RUNNING),
    ("ProfSvc", "User Profile Service", SHARE_PROCESS, RUNNING),
    ("SENS", "System Event Notification Service", SHARE_PROCESS, RUNNING),
    ("ShellHWDetection", "Shell Hardware Detection", SHARE_PROCESS, RUNNING),
    ("Themes", "Themes", SHARE_PROCESS, RUNNING),
    ("WinDefend", "Windows Defender", OWN_PROCESS, RUNNING),
    ("wscsvc", "Security Center", SHARE_PROCESS, RUNNING),
    ("wuauserv", "Windows Update", SHARE_PROCESS, RUNNING),
    ("Fax", "Fax", OWN_PROCESS, STOPPED),
    ("RemoteRegistry", "Remote Registry", SHARE_PROCESS, STOPPED),
    ("SNMPTRAP", "SNMP Trap", OWN_PROCESS, STOPPED),
    ("TapiSrv", "Telephony", SHARE_PROCESS, STOPPED),
    ("WebClient", "WebClient", SHARE_PROCESS, STOPPED),
    ("seclogon", "Secondary Logon", SHARE_PROCESS, STOPPED),
    ("AeLookupSvc", "Application Experience", SHARE_PROCESS, STOPPED),
    ("Browser", "Computer Browser", SHARE_PROCESS, STOPPED),
    ("TrustedInstaller", "Windows Modules Installer", OWN_PROCESS, STOPPED),
    ("VSS", "Volume Shadow Copy", OWN_PROCESS, STOPPED),
    ("swprv", "Microsoft Software Shadow Copy Provider", OWN_PROCESS, STOPPED),
    ("wbengine", "Block Level Backup Engine Service", OWN_PROCESS, STOPPED),
];

emu_struct! {
    pub struct SERVICE_TABLE_ENTRY {
        lpServiceName: Ptr,
        lpServiceProc: Ptr,
    }
}
