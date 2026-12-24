"""
Run the Python version of Speakeasy with corrections for some of its known differences from Windows.

These differences change many reports, for example each heap address of a driver. With the corrections, compare.py shows
the other differences of these samples. Use this program as the --command of baseline.py. The import of this module also
applies the corrections.
"""

import ntpath

from speakeasy.cli import main
from speakeasy.engines.unicorn_eng import EmuEngine
from speakeasy.windows.netman import WininetRequest
from speakeasy.windows.objman import Driver
from speakeasy.windows.winemu import WindowsEmulator
from speakeasy.winenv import arch

init_engine = EmuEngine.init_engine
init_driver_object = Driver.init_driver_object
format_http_request = WininetRequest.format_http_request
hook_mem_read = WindowsEmulator._hook_mem_read
hook_interrupt = WindowsEmulator._hook_interrupt
GDT_SIZE = 0x1000
SECURITY_COOKIE_FAILURE = 6


def init_engine_with_fpu_state(self, eng_arch, mode):
    """A Windows thread starts with these control words. The first run of the Python version starts with 0."""
    init_engine(self, eng_arch, mode)
    self.reg_write(arch.X86_REG_FPCW, 0x27F)
    self.reg_write(arch.X86_REG_MXCSR, 0x1F80)


def init_driver_object_with_file_name(self, name=None, pe=None):
    """The driver object has the name of the file, without the directory."""
    if pe and not name:
        name = "\\Driver\\" + ntpath.basename(ntpath.splitext(pe.path)[0])
    init_driver_object(self, name, pe)


def format_http_request_with_query(self, *args, **kwargs):
    """The request line contains the query."""
    path = self.objname
    self.objname = path._replace(path=path.path + (f"?{path.query}" if path.query else ""))
    try:
        return format_http_request(self, *args, **kwargs)
    finally:
        self.objname = path


def hook_mem_read_of_program(self, emu, access, address, size, value):
    """The report has no accesses to the GDT, which the processor reads when a segment register changes."""
    gdt = self.reg_read(arch.X86_REG_GDTR)[1]
    if gdt <= address < gdt + GDT_SIZE:
        return True
    return hook_mem_read(self, emu, access, address, size, value)


def hook_interrupt_with_return(self, emu, intnum):
    """The return after a fast fail does not run the first instruction after `int 0x29`, so the coverage omits it."""
    if intnum == 0x29 and self.is_kernel_mode and self.reg_read(arch.X86_REG_ECX) == SECURITY_COOKIE_FAILURE:
        self.emu_eng.clear_exception_state()
        self.set_pc(self.pop_stack())
        return True
    return hook_interrupt(self, emu, intnum)


EmuEngine.init_engine = init_engine_with_fpu_state
Driver.init_driver_object = init_driver_object_with_file_name
WininetRequest.format_http_request = format_http_request_with_query
WindowsEmulator._hook_mem_read = hook_mem_read_of_program
WindowsEmulator._hook_interrupt = hook_interrupt_with_return

if __name__ == "__main__":
    main()
