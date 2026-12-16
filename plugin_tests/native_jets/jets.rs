// Jets of both test plugins. Each plugin includes this file, because a library can extend the
// jets of only one chain.

use jet_plugin_abi::{CFrameItem, JetEnv, read_bits, write_bits};

/// `fn tx_size() -> u32`: size of the transaction without input witnesses.
unsafe extern "C" fn tx_size(dst: *mut CFrameItem, _: CFrameItem, env: *const JetEnv) -> bool {
    let size = unsafe { (*env).tx.len } as u64;
    unsafe { write_bits(&mut *dst, size, 32) };
    true
}

/// `fn script_byte(index: u16) -> Option<u8>`: a byte of the script being spent.
unsafe extern "C" fn script_byte(
    dst: *mut CFrameItem,
    mut src: CFrameItem,
    env: *const JetEnv,
) -> bool {
    let script = unsafe { (*env).redeem_script.as_slice() };
    let index = unsafe { read_bits(&mut src, 16) } as usize;
    let (tag, byte) = match script.get(index) {
        Some(byte) => (1, u64::from(*byte)),
        None => (0, 0),
    };
    unsafe {
        write_bits(&mut *dst, tag, 1);
        write_bits(&mut *dst, byte, 8);
    }
    true
}

/// `fn divide(a: u64, b: u64) -> u64`: fails if `b` is zero.
unsafe extern "C" fn divide(dst: *mut CFrameItem, mut src: CFrameItem, _: *const JetEnv) -> bool {
    let [a, b] = [0; 2].map(|_: u64| unsafe { read_bits(&mut src, 64) });
    let Some(quotient) = a.checked_div(b) else {
        return false;
    };
    unsafe { write_bits(&mut *dst, quotient, 64) };
    true
}

/// `fn never_return()`: a broken jet.
unsafe extern "C" fn never_return(_: *mut CFrameItem, _: CFrameItem, _: *const JetEnv) -> bool {
    loop {
        std::hint::spin_loop();
    }
}

macro_rules! register {
    ($base:ident) => {
        jet_plugin_abi::register_jets! {
            base: $base,
            jets: {
                tx_size: "1" -> "i" {
                    cost_milliweight: 100,
                    code: 0b1111_1111_00,
                    code_len: 10,
                    cmr: [0xa1; 32],
                },
                script_byte: "s" -> "+1c" {
                    cost_milliweight: 100,
                    code: 0b1111_1111_01,
                    code_len: 10,
                    cmr: [0xa2; 32],
                },
                divide: "*ll" -> "l" {
                    cost_milliweight: 200,
                    code: 0b1111_1111_10,
                    code_len: 10,
                    cmr: [0xa3; 32],
                },
                never_return: "1" -> "1" {
                    cost_milliweight: 100,
                    code: 0b1111_1111_11,
                    code_len: 10,
                    cmr: [0xa4; 32],
                },
            },
        }
    };
}
