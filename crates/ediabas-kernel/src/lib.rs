//! Pure semantics of the BEST/1 arithmetic unit.
//!
//! Everything in this crate is a total function on machine integers: no I/O, no allocation, no
//! floating point, no `unsafe`, no panics.  This is the part of the port for which equality with the
//! compiled C# is machine-checked (see `proofs/`), so keep it free of anything a model checker
//! cannot handle.
#![no_std]
#![forbid(unsafe_code)]

/// Processor flags (`EdiabasNet.Flags`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    pub carry: bool,
    pub zero: bool,
    pub sign: bool,
    pub overflow: bool,
}

/// The C# code throws `ArgumentOutOfRangeException` for operand widths other than 1, 2 and 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadLength;

const fn sign_mask(len: u32) -> Result<u32, BadLength> {
    match len {
        1 => Ok(0x0000_0080),
        2 => Ok(0x0000_8000),
        4 => Ok(0x8000_0000),
        _ => Err(BadLength),
    }
}

/// `Operand.GetValueMask` / `Register.GetValueMask`.
pub const fn value_mask(len: u32) -> Result<u32, BadLength> {
    match len {
        1 => Ok(0x0000_00FF),
        2 => Ok(0x0000_FFFF),
        4 => Ok(0xFFFF_FFFF),
        _ => Err(BadLength),
    }
}

impl Flags {
    /// `Flags.UpdateFlags`: sets Z and S.
    pub fn update(&mut self, value: u32, len: u32) -> Result<(), BadLength> {
        let mask = value_mask(len)?;
        let sign = sign_mask(len)?;
        self.zero = value & mask == 0;
        self.sign = value & sign != 0;
        Ok(())
    }

    /// `Flags.SetOverflow`.
    pub fn set_overflow(
        &mut self,
        v1: u32,
        v2: u32,
        result: u32,
        len: u32,
    ) -> Result<(), BadLength> {
        let m = sign_mask(len)?;
        self.overflow = v1 & m == v2 & m && v1 & m != result & m;
        Ok(())
    }

    /// `Flags.SetCarry`.
    pub fn set_carry(&mut self, wide: u64, len: u32) -> Result<(), BadLength> {
        let m: u64 = match len {
            1 => 0x1_00,
            2 => 0x1_0000,
            4 => 0x1_0000_0000,
            _ => return Err(BadLength),
        };
        self.carry = wide & m != 0;
        Ok(())
    }

    /// `Flags.ToValue`.
    pub const fn to_value(self) -> u32 {
        self.carry as u32
            | (self.zero as u32) << 1
            | (self.sign as u32) << 2
            | (self.overflow as u32) << 3
    }

    /// `Flags.FromValue`.
    pub const fn from_value(v: u32) -> Self {
        Flags {
            carry: v & 1 != 0,
            zero: v & 2 != 0,
            sign: v & 4 != 0,
            overflow: v & 8 != 0,
        }
    }

    /// Flags after `adds` / `addc`; `v1` already includes the incoming carry.
    pub fn after_add(&mut self, v0: u32, v1: u32, wide: u64, len: u32) -> Result<(), BadLength> {
        self.update(wide as u32, len)?;
        self.set_overflow(v0, v1, wide as u32, len)?;
        self.set_carry(wide, len)
    }

    /// Flags after `subb` / `subc` / `comp`; `v1` already includes the incoming carry.
    pub fn after_sub(&mut self, v0: u32, v1: u32, wide: u64, len: u32) -> Result<(), BadLength> {
        self.update(wide as u32, len)?;
        self.set_overflow(v0, v1.wrapping_neg(), wide as u32, len)?;
        self.set_carry(wide, len)
    }

    /// Flags after the logic operations, `test`, shifts, `mult`, ...
    pub fn after_logic(&mut self, value: u32, len: u32) -> Result<(), BadLength> {
        self.overflow = false;
        self.update(value, len)
    }
}

/// Second operand of `addc`/`subc`: the carry is added *before* the flags are derived and wraps.
pub const fn with_carry(v1: u32, carry: bool) -> u32 {
    if carry {
        v1.wrapping_add(1)
    } else {
        v1
    }
}

/// 64 bit intermediate sum.
pub const fn add_wide(v0: u32, v1: u32) -> u64 {
    v0 as u64 + v1 as u64
}

/// 64 bit intermediate difference (wraps below zero).
pub const fn sub_wide(v0: u32, v1: u32) -> u64 {
    (v0 as u64).wrapping_sub(v1 as u64)
}

/// `lsl` and `asl` (identical in EdiabasLib).  A negative shift leaves value and carry untouched.
pub fn shift_left(flags: &mut Flags, value: u32, shift: i32, len: u32) -> u32 {
    let bits = len.wrapping_mul(8);
    if shift < 0 {
        return value;
    }
    if shift == 0 {
        flags.carry = false;
        return value;
    }
    let s = shift as u32;
    flags.carry = s <= bits && value & 1u32.wrapping_shl(len.wrapping_shl(3).wrapping_sub(s)) != 0;
    if s >= bits {
        0
    } else {
        value.wrapping_shl(s)
    }
}

/// `lsr`.
pub fn shift_right_logical(flags: &mut Flags, value: u32, shift: i32, len: u32) -> u32 {
    let bits = len.wrapping_mul(8);
    if shift < 0 {
        return value;
    }
    if shift == 0 {
        flags.carry = false;
        return value;
    }
    let s = shift as u32;
    flags.carry = s <= bits && value & 1u32.wrapping_shl(s - 1) != 0;
    if s >= bits {
        0
    } else {
        value.wrapping_shr(s)
    }
}

/// `asr`.
pub fn shift_right_arith(
    flags: &mut Flags,
    value: u32,
    shift: i32,
    len: u32,
) -> Result<u32, BadLength> {
    let bits = len.wrapping_mul(8);
    if shift < 0 {
        return Ok(value);
    }
    if shift == 0 {
        flags.carry = false;
        return Ok(value);
    }
    let s = shift as u32;
    let sign = 1u32.wrapping_shl(bits.wrapping_sub(1));
    let probe = if s > bits {
        sign
    } else {
        1u32.wrapping_shl(s - 1)
    };
    flags.carry = value & probe != 0;
    if s >= bits {
        return Ok(if value & sign != 0 { 0xFFFF_FFFF } else { 0 });
    }
    match len {
        1 => Ok((value as i8 as i32).wrapping_shr(s) as u32),
        2 => Ok((value as i16 as i32).wrapping_shr(s) as u32),
        4 => Ok((value as i32).wrapping_shr(s) as u32),
        _ => Err(BadLength),
    }
}

/// `mult`: signed product of the sign-extended operands, truncated to 32 bits.
pub fn mult(v1: u32, v2: u32, len: u32) -> Result<u32, BadLength> {
    let (a, b) = match len {
        1 => (v1 as i8 as i32, v2 as i8 as i32),
        2 => (v1 as i16 as i32, v2 as i16 as i32),
        4 => (v1 as i32, v2 as i32),
        _ => return Err(BadLength),
    };
    Ok(a.wrapping_mul(b) as u32)
}

/// Upper half of `mult`, stored in the second operand.  It is taken from the already truncated
/// 32 bit product, so it is always 0 for 32 bit operands (an upstream property, kept).
pub const fn mult_high(product: u32, len: u32) -> u32 {
    (product as u64).wrapping_shr(len.wrapping_shl(3)) as u32
}

/// `divs`: quotient and remainder; `None` is the "division by zero" error, which EdiabasLib also
/// raises for `i32::MIN / -1` and invalid widths.  8 and 16 bit operands are *not* sign extended
/// (documented upstream as an EDIABAS failure that is reproduced on purpose).
pub fn divs(v1: u32, v2: u32, len: u32) -> Option<(u32, u32)> {
    if !matches!(len, 1 | 2 | 4) {
        return None;
    }
    let (a, b) = (v1 as i32, v2 as i32);
    Some((a.checked_div(b)? as u32, a.checked_rem(b)? as u32))
}

/// The register/operand instructions of the arithmetic unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluOp {
    Comp,
    Subb,
    Subc,
    Adds,
    Addc,
    Mult,
    Divs,
    And,
    Or,
    Xor,
    Not,
    Test,
    Asr,
    Lsl,
    Lsr,
    Asl,
}

/// What an instruction does to the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AluOut {
    /// New value of the first operand (`None`: only the flags change).
    pub first: Option<u32>,
    /// New value of the second operand, stored only if that operand is a register.
    pub second: Option<u32>,
    pub flags: Flags,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AluError {
    BadLength,
    /// `EDIABAS_BIP_0007`
    Division,
}

impl From<BadLength> for AluError {
    fn from(_: BadLength) -> Self {
        AluError::BadLength
    }
}

/// One complete instruction: operand values and width in, new values and flags out.
pub fn alu(op: AluOp, mut flags: Flags, v0: u32, v1: u32, len: u32) -> Result<AluOut, AluError> {
    let (mut first, mut second) = (None, None);
    match op {
        AluOp::Comp | AluOp::Subb | AluOp::Subc => {
            let v1 = with_carry(v1, op == AluOp::Subc && flags.carry);
            let wide = sub_wide(v0, v1);
            flags.after_sub(v0, v1, wide, len)?;
            if op != AluOp::Comp {
                first = Some(wide as u32);
            }
        }
        AluOp::Adds | AluOp::Addc => {
            let v1 = with_carry(v1, op == AluOp::Addc && flags.carry);
            let wide = add_wide(v0, v1);
            flags.after_add(v0, v1, wide, len)?;
            first = Some(wide as u32);
        }
        AluOp::Divs => {
            let (quotient, remainder) = divs(v0, v1, len).ok_or(AluError::Division)?;
            flags.after_logic(quotient, len)?;
            first = Some(quotient);
            second = Some(remainder);
        }
        _ => {
            let shift = v1 as i32;
            let v = match op {
                AluOp::Mult => mult(v0, v1, len)?,
                AluOp::Or => v0 | v1,
                AluOp::Xor => v0 ^ v1,
                AluOp::Not => !v0,
                AluOp::Asr => shift_right_arith(&mut flags, v0, shift, len)?,
                AluOp::Lsr => shift_right_logical(&mut flags, v0, shift, len),
                AluOp::Lsl | AluOp::Asl => shift_left(&mut flags, v0, shift, len),
                _ => v0 & v1,
            };
            flags.after_logic(v, len)?;
            if op != AluOp::Test {
                first = Some(v);
            }
            if op == AluOp::Mult {
                second = Some(mult_high(v, len));
            }
        }
    }
    Ok(AluOut {
        first,
        second,
        flags,
    })
}

/// Condition of the flag-dependent jumps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    C,
    Ae,
    Z,
    Nz,
    V,
    Nv,
    Mi,
    Pl,
    G,
    Ge,
    L,
    Le,
    A,
    Be,
}

/// Is the jump taken?
pub const fn branch(cond: Cond, f: Flags) -> bool {
    match cond {
        Cond::C => f.carry,
        Cond::Ae => !f.carry,
        Cond::Z => f.zero,
        Cond::Nz => !f.zero,
        Cond::V => f.overflow,
        Cond::Nv => !f.overflow,
        Cond::Mi => f.sign,
        Cond::Pl => !f.sign,
        Cond::G => f.sign == f.overflow && !f.zero,
        Cond::Ge => f.zero || f.sign == f.overflow,
        Cond::L => !f.zero && f.sign != f.overflow,
        Cond::Le => f.sign != f.overflow || f.zero,
        Cond::A => !f.carry && !f.zero,
        Cond::Be => f.carry || f.zero,
    }
}

/// Trap state set by `sett #0`.
pub const TRAP_ANY: i32 = 0x4000_0000;

/// Error detection of `jt`/`jnt`.  Without an argument the two opcodes deliberately differ.
pub const fn trap_detected(trap_bit: i32, test_bit: Option<u32>, is_jnt: bool) -> bool {
    match test_bit {
        Some(0) => trap_bit >= TRAP_ANY,
        Some(t) => trap_bit == t as i32 || (trap_bit == 0 && t == 32),
        None if is_jnt => trap_bit >= TRAP_ANY,
        None => trap_bit >= 0,
    }
}

/// Integer register views on the shared 32 byte register file (B/A 1 byte, I 2 bytes, L 4 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntReg {
    Ab(u8),
    I(u8),
    L(u8),
}

impl IntReg {
    /// Size in bytes
    pub const fn width(self) -> u32 {
        match self {
            IntReg::Ab(_) => 1,
            IntReg::I(_) => 2,
            IntReg::L(_) => 4,
        }
    }

    const fn base(self) -> usize {
        // The masks never change a register that exists; they make the function total.
        match self {
            IntReg::Ab(i) => (i & 31) as usize,
            IntReg::I(i) => (i & 15) as usize * 2,
            IntReg::L(i) => (i & 7) as usize * 4,
        }
    }

    /// `Register.GetValueData`.
    pub fn read(self, file: &[u8; 32]) -> u32 {
        let b = self.base();
        match self {
            IntReg::Ab(_) => file[b] as u32,
            IntReg::I(_) => file[b] as u32 | (file[b + 1] as u32) << 8,
            IntReg::L(_) => u32::from_le_bytes([file[b], file[b + 1], file[b + 2], file[b + 3]]),
        }
    }

    /// `Register.SetValueData`.
    pub fn write(self, file: &mut [u8; 32], value: u32) {
        let b = self.base();
        let v = value.to_le_bytes();
        let mut i = 0;
        while i < self.width() as usize {
            file[b + i] = v[i];
            i += 1;
        }
    }
}
