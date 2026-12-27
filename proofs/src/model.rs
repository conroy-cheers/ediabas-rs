//! What the translated methods see of the interpreter.  This file is written by hand and therefore
//! part of the trusted base of the proofs.

/// Processor flags, separate from the type of the kernel on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefFlags {
    pub carry: bool,
    pub zero: bool,
    pub sign: bool,
    pub overflow: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exc {
    /// Any exception the C# code throws itself
    Argument,
    /// `EdiabasNet.RaiseError(code)`
    Raised(i32),
    /// The translated code left the part that is modelled
    Unmodelled,
}

/// `ErrorCodes.EDIABAS_BIP_0007`
pub const BIP_0007: i32 = 67;

pub struct Env {
    pub flags: RefFlags,
    pub trap_bit: i32,
    /// `EdiabasNet._byteRegisters`, only used by the methods of `Register`
    pub regs: [u8; 32],
    pub reg_type: i32,
    pub reg_index: u32,
    /// Common operand width (`GetArgsValueLength`)
    pub len: u32,
    /// Operand values as `Operand.GetValueData` returns them
    pub values: [u32; 2],
    pub is_register: [bool; 2],
    /// 0 is `OpAddrMode.None`
    pub addr_mode: [i32; 2],
    /// Values stored with `Operand.SetRawData`
    pub stored: [Option<u32>; 2],
    /// New program counter
    pub jump: Option<u32>,
}

impl Env {
    /// `Operand.GetValueData`: a stored value reads back truncated to the operand width.
    pub fn get(&self, operand: usize, len: Option<u32>) -> u32 {
        let len = len.unwrap_or(self.len);
        match self.stored[operand] {
            None => self.values[operand],
            Some(v) => match len {
                1 => v & 0xFF,
                2 => v & 0xFFFF,
                _ => v,
            },
        }
    }

    /// `Operand.SetRawData`
    pub fn set(&mut self, operand: usize, value: u32, len: Option<u32>) {
        assert!(len.is_none() || len == Some(self.len));
        self.stored[operand] = Some(value);
    }
}
