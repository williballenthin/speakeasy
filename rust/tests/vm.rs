use icicle_cpu::{ValueSource, mem::perm};
use speakeasy::engines::vm::{Vm, VmExit};

fn vm(is_64bit: bool, code: &[u8]) -> Vm {
    let mut vm = Vm::new(is_64bit).unwrap();
    vm.map(0x10000, 0x10fff, perm::READ | perm::WRITE | perm::EXEC).unwrap();
    vm.map(0x20000, 0x20fff, perm::READ | perm::WRITE).unwrap();
    assert!(vm.write(0x10000, code));
    vm.set_pc(0x10000);
    vm
}

#[test]
fn counts_the_instructions_of_a_loop() {
    for bits in [false, true] {
        // mov ecx, 1000; dec ecx (ff c9); jnz -4; hlt
        let mut m = vm(bits, b"\xb9\xe8\x03\x00\x00\xff\xc9\x75\xfc\xf4");
        let exit = m.run(1_000_000);
        assert_eq!(exit, VmExit::System);
        assert_eq!(m.instruction_count(), 2002);
        let ecx = m.cpu.arch.sleigh.get_varnode("ECX").unwrap();
        assert_eq!(m.cpu.read_var::<u32>(ecx), 0);
    }
}
