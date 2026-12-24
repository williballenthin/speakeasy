use crate::emu_struct;

pub const USB_DEVICE_DESCRIPTOR_TYPE: u32 = 0x01;
pub const USB_CONFIGURATION_DESCRIPTOR_TYPE: u32 = 0x02;
pub const USB_STRING_DESCRIPTOR_TYPE: u32 = 0x03;
pub const USB_INTERFACE_DESCRIPTOR_TYPE: u32 = 0x04;
pub const USB_ENDPOINT_DESCRIPTOR_TYPE: u32 = 0x05;

pub const USB_ENDPOINT_TYPE_MASK: u32 = 0x03;
pub const USB_ENDPOINT_TYPE_CONTROL: u32 = 0x00;
pub const USB_ENDPOINT_TYPE_ISOCHRONOUS: u32 = 0x01;
pub const USB_ENDPOINT_TYPE_BULK: u32 = 0x02;
pub const USB_ENDPOINT_TYPE_INTERRUPT: u32 = 0x03;

pub const USB_DIR_IN: u32 = 0x80;
pub const USB_DIR_OUT: u32 = 0x00;

emu_struct! {
    pub struct USB_DEVICE_DESCRIPTOR pack(1) {
        bLength: u8,
        bDescriptorType: u8,
        bcdUSB: u16,
        bDeviceClass: u8,
        bDeviceSubClass: u8,
        bDeviceProtocol: u8,
        bMaxPacketSize0: u8,
        idVendor: u16,
        idProduct: u16,
        bcdDevice: u16,
        iManufacturer: u8,
        iProduct: u8,
        iSerialNumber: u8,
        bNumConfigurations: u8,
    }

    pub struct USB_CONFIGURATION_DESCRIPTOR pack(1) {
        bLength: u8,
        bDescriptorType: u8,
        wTotalLength: u16,
        bNumInterfaces: u8,
        bConfigurationValue: u8,
        iConfiguration: u8,
        bmAttributes: u8,
        MaxPower: u8,
    }

    pub struct USB_INTERFACE_DESCRIPTOR pack(1) {
        bLength: u8,
        bDescriptorType: u8,
        bInterfaceNumber: u8,
        bAlternateSetting: u8,
        bNumEndpoints: u8,
        bInterfaceClass: u8,
        bInterfaceSubClass: u8,
        bInterfaceProtocol: u8,
        iInterface: u8,
    }

    pub struct USB_ENDPOINT_DESCRIPTOR pack(1) {
        bLength: u8,
        bDescriptorType: u8,
        bEndpointAddress: u8,
        bmAttributes: u8,
        wMaxPacketSize: u16,
        bInterval: u8,
    }

    pub struct USBD_VERSION_INFORMATION {
        USBDI_Version: u32,
        Supported_USB_Version: u32,
    }
}
