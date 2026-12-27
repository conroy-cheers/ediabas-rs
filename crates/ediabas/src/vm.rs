//! Registers, operands and operand access of the BEST/1 machine.

use crate::dotnet::{cp1252_decode, cp1252_encode, format_f64};
use crate::error::{ErrorCode, Fault, FileError, ProgramError};
use crate::program::Program;
use crate::traps::Traps;
use ediabas_kernel::{value_mask, BadLength, Flags, IntReg};

type Result<T> = std::result::Result<T, Fault>;

impl From<BadLength> for Fault {
    fn from(_: BadLength) -> Self {
        ProgramError::OperandLength.into()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reg {
    Int(IntReg),
    F(u8),
    S(u8),
}

impl Reg {
    /// `GetRegister`
    fn decode(code: u8) -> Result<Reg> {
        Ok(match code {
            0x00..=0x0F => Reg::Int(IntReg::Ab(code)),
            0x10..=0x17 => Reg::Int(IntReg::I(code - 0x10)),
            0x18..=0x1B => Reg::Int(IntReg::L(code - 0x18)),
            0x1C..=0x23 => Reg::S(code - 0x1C),
            0x24..=0x2B => Reg::F(code - 0x24),
            0x2C..=0x33 => Reg::S(code - 0x2C + 8),
            0x80..=0x8F => Reg::Int(IntReg::Ab(code - 0x80 + 16)),
            0x90..=0x97 => Reg::Int(IntReg::I(code - 0x90 + 8)),
            0x98..=0x9B => Reg::Int(IntReg::L(code - 0x98 + 4)),
            _ => return Err(ProgramError::InvalidRegister(code).into()),
        })
    }

    fn name(self) -> String {
        match self {
            Reg::Int(IntReg::Ab(i)) if i > 15 => format!("A{:X}", i - 16),
            Reg::Int(IntReg::Ab(i)) => format!("B{i:X}"),
            Reg::Int(IntReg::I(i)) => format!("I{i:X}"),
            Reg::Int(IntReg::L(i)) => format!("L{i:X}"),
            Reg::F(i) => format!("F{i:X}"),
            Reg::S(i) => format!("S{i:X}"),
        }
    }
}

/// `EdiabasNet.OpAddrMode`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Mode {
    #[default]
    None,
    RegS,
    RegAb,
    RegI,
    RegL,
    Imm8,
    Imm16,
    Imm32,
    ImmStr,
    IdxImm,
    IdxReg,
    IdxRegImm,
    IdxImmLenImm,
    IdxImmLenReg,
    IdxRegLenImm,
    IdxRegLenReg,
}

const MODES: [Mode; 16] = [
    Mode::None,
    Mode::RegS,
    Mode::RegAb,
    Mode::RegI,
    Mode::RegL,
    Mode::Imm8,
    Mode::Imm16,
    Mode::Imm32,
    Mode::ImmStr,
    Mode::IdxImm,
    Mode::IdxReg,
    Mode::IdxRegImm,
    Mode::IdxImmLenImm,
    Mode::IdxImmLenReg,
    Mode::IdxRegLenImm,
    Mode::IdxRegLenReg,
];

/// Index, length or increment of an operand.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Part {
    #[default]
    None,
    Imm(u32),
    Reg(Reg),
}

/// First component of an operand.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) enum Head {
    #[default]
    None,
    Reg(Reg),
    Imm(u32),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Operand {
    pub mode: Mode,
    pub d1: Head,
    pub d2: Part,
    pub d3: Part,
}

/// `Operand.GetRawData` result
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Raw {
    Val(u32),
    Float(f64),
    Bytes(Vec<u8>),
}

/// `StringData`: a fixed buffer with a separate length.
#[derive(Clone, Debug)]
pub(crate) struct StrReg {
    pub buf: Vec<u8>,
    pub len: usize,
}

/// Register file and flags.
pub(crate) struct Regs {
    pub bytes: [u8; 32],
    pub floats: [f64; 16],
    pub strings: Vec<StrReg>,
    pub flags: Flags,
    pub array_size: u32,
}

/// The state of the interpreter
pub(crate) struct Machine {
    pub regs: Regs,
    pub stack: Vec<u8>,
    pub pc: u32,
    pub token_separator: String,
    pub token_index: u32,
    pub float_precision: u32,
}

impl Machine {
    pub fn new() -> Self {
        Machine {
            regs: Regs::new(),
            stack: Vec::new(),
            pc: 0,
            token_separator: String::new(),
            token_index: 0,
            float_precision: 4,
        }
    }

    /// Prepares the next job.  It sees the numbers in the registers and the settings for tokens and
    /// floating point texts that the last one has left.
    pub fn start(&mut self, pc: u32, array_size: u32) {
        self.stack.clear();
        self.regs.flags = Flags::default();
        for s in &mut self.regs.strings {
            s.buf.fill(0);
            s.len = 0;
        }
        self.regs.set_array_size(array_size);
        self.pc = pc;
    }
}

impl Operand {
    /// `GetOpArg`: decodes an operand and advances `pc`
    pub fn decode(file: &Program, pc: &mut usize, mode: u8) -> Result<Operand> {
        let mode = MODES[(mode & 15) as usize];
        let mut take = |n: usize| {
            let b = file.read(*pc, n)?;
            *pc += n;
            Ok::<_, Fault>(b)
        };
        let u16_at = |b: &[u8], i: usize| u16::from_le_bytes([b[i], b[i + 1]]) as u32;
        let reg = |c: u8| Reg::decode(c);
        let part = |c: u8| Reg::decode(c).map(Part::Reg);
        let mut op = Operand {
            mode,
            ..Default::default()
        };
        match mode {
            Mode::None => {}
            Mode::RegS | Mode::RegAb | Mode::RegI | Mode::RegL => {
                op.d1 = Head::Reg(reg(take(1)?[0])?)
            }
            Mode::Imm8 => op.d1 = Head::Imm(take(1)?[0] as u32),
            Mode::Imm16 => op.d1 = Head::Imm(u16_at(&take(2)?, 0)),
            Mode::Imm32 => {
                let b = take(4)?;
                op.d1 = Head::Imm(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            }
            Mode::ImmStr => {
                let n = u16_at(&take(2)?, 0) as u16 as i16;
                let n = usize::try_from(n).map_err(|_| FileError::InvalidCount)?;
                op.d1 = Head::Bytes(take(n)?);
            }
            Mode::IdxImm => {
                let b = take(3)?;
                op.d1 = Head::Reg(reg(b[0])?);
                op.d2 = Part::Imm(u16_at(&b, 1));
            }
            Mode::IdxReg => {
                let b = take(2)?;
                op.d1 = Head::Reg(reg(b[0])?);
                op.d2 = part(b[1])?;
            }
            Mode::IdxRegImm | Mode::IdxRegLenImm => {
                let b = take(4)?;
                op.d1 = Head::Reg(reg(b[0])?);
                op.d2 = part(b[1])?;
                op.d3 = Part::Imm(u16_at(&b, 2));
            }
            Mode::IdxImmLenImm => {
                let b = take(5)?;
                op.d1 = Head::Reg(reg(b[0])?);
                op.d2 = Part::Imm(u16_at(&b, 1));
                op.d3 = Part::Imm(u16_at(&b, 3));
            }
            Mode::IdxImmLenReg => {
                let b = take(4)?;
                op.d1 = Head::Reg(reg(b[0])?);
                op.d2 = Part::Imm(u16_at(&b, 1));
                op.d3 = part(b[3])?;
            }
            Mode::IdxRegLenReg => {
                let b = take(3)?;
                op.d1 = Head::Reg(reg(b[0])?);
                op.d2 = part(b[1])?;
                op.d3 = part(b[2])?;
            }
        }
        Ok(op)
    }

    /// `GetDataType() == typeof(byte[])`
    pub fn is_array(&self) -> bool {
        !matches!(
            self.mode,
            Mode::None
                | Mode::RegAb
                | Mode::RegI
                | Mode::RegL
                | Mode::Imm8
                | Mode::Imm16
                | Mode::Imm32
        )
    }

    /// `OpData1.GetType() == typeof(Register)`; a missing operand throws
    pub fn is_reg(&self) -> Result<bool> {
        match self.d1 {
            Head::None => Err(ProgramError::MissingOperand.into()),
            Head::Reg(_) => Ok(true),
            _ => Ok(false),
        }
    }

    /// Register of the operand, or the "Invalid type" exception of the opcode.
    pub fn reg(&self) -> Result<Reg> {
        match self.d1 {
            Head::Reg(r) => Ok(r),
            Head::None => Err(ProgramError::MissingOperand.into()),
            _ => Err(ProgramError::OperandType.into()),
        }
    }
}

impl Part {
    /// `(EdValueType)OpDataN`: a cast that throws for registers and missing operands
    pub fn cast(self) -> Result<u32> {
        match self {
            Part::Imm(v) => Ok(v),
            Part::Reg(_) => Err(ProgramError::OperandType.into()),
            Part::None => Err(ProgramError::MissingOperand.into()),
        }
    }
}

const BIP_0001: ErrorCode = ErrorCode::bip(1);

impl Regs {
    pub fn new() -> Self {
        Regs {
            bytes: [0; 32],
            floats: [0.0; 16],
            strings: vec![
                StrReg {
                    buf: vec![0; 1024],
                    len: 0
                };
                16
            ],
            flags: Flags::default(),
            array_size: 1024,
        }
    }

    /// `ArrayMaxBufSize` setter; buffers only grow
    pub fn set_array_size(&mut self, size: u32) {
        self.array_size = size;
        for s in &mut self.strings {
            if size as usize > s.buf.len() {
                s.buf = vec![0; size as usize];
            }
        }
    }

    /// `ArrayMaxSize`
    pub fn max(&self) -> u32 {
        self.array_size.wrapping_sub(1)
    }

    pub fn int(&self, r: Reg) -> Result<u32> {
        match r {
            Reg::Int(i) => Ok(i.read(&self.bytes)),
            _ => Err(ProgramError::OperandType.into()),
        }
    }

    fn part(&self, p: Part) -> Result<u32> {
        match p {
            Part::Imm(v) => Ok(v),
            Part::Reg(r) => self.int(r),
            Part::None => Err(ProgramError::MissingOperand.into()),
        }
    }

    fn string(&self, r: Reg) -> Result<&StrReg> {
        match r {
            Reg::S(i) => Ok(&self.strings[i as usize]),
            _ => Err(ProgramError::OperandType.into()),
        }
    }

    /// `Register.GetArrayData(false)`
    pub fn array(&self, r: Reg) -> Result<Vec<u8>> {
        let s = self.string(r)?;
        // the buffer may be shorter than the length after `NewArrayLength`; Array.Copy throws then
        s.buf
            .get(..s.len)
            .map(<[u8]>::to_vec)
            .ok_or(ProgramError::OutOfRange.into())
    }

    /// `Register.GetArrayData(true)`
    pub fn buffer(&mut self, r: Reg) -> Result<&mut Vec<u8>> {
        match r {
            Reg::S(i) => Ok(&mut self.strings[i as usize].buf),
            _ => Err(ProgramError::OperandType.into()),
        }
    }

    /// `StringData.SetData`
    pub fn set_array(&mut self, traps: &mut Traps, r: Reg, v: &[u8]) -> Result<()> {
        let Reg::S(i) = r else {
            return Err(ProgramError::OperandType.into());
        };
        let s = &mut self.strings[i as usize];
        if v.len() > s.buf.len() {
            return Ok(traps.report(BIP_0001)?);
        }
        s.buf[..v.len()].copy_from_slice(v);
        s.len = v.len();
        Ok(())
    }

    /// `Operand.GetRawData`
    pub fn raw(&self, traps: &mut Traps, op: &Operand) -> Result<Raw> {
        let reg = match op.d1 {
            Head::Reg(r) => Ok(r),
            _ => Err(ProgramError::OperandType),
        };
        match op.mode {
            Mode::RegS | Mode::RegAb | Mode::RegI | Mode::RegL => {
                let r = reg?;
                Ok(match r {
                    Reg::Int(i) => Raw::Val(i.read(&self.bytes)),
                    Reg::F(i) => Raw::Float(self.floats[i as usize]),
                    Reg::S(_) => Raw::Bytes(self.array(r)?),
                })
            }
            Mode::Imm8 | Mode::Imm16 | Mode::Imm32 | Mode::ImmStr => Ok(match &op.d1 {
                Head::Imm(v) => Raw::Val(*v),
                Head::Bytes(b) => Raw::Bytes(b.clone()),
                _ => return Err(ProgramError::MissingOperand.into()),
            }),
            Mode::IdxImm | Mode::IdxReg | Mode::IdxRegImm => {
                let data = &self.string(reg?)?.buf;
                let mut index = self.part(op.d2)?;
                if op.mode == Mode::IdxRegImm {
                    index = index.wrapping_add(self.part(op.d3)?);
                }
                if index as u64 + 1 > self.max() as u64 {
                    traps.report(BIP_0001)?;
                    return Ok(Raw::Bytes(Vec::new()));
                }
                Ok(Raw::Bytes(
                    data.get(index as usize..).unwrap_or(&[]).to_vec(),
                ))
            }
            Mode::IdxImmLenImm | Mode::IdxImmLenReg | Mode::IdxRegLenImm | Mode::IdxRegLenReg => {
                let data = &self.string(reg?)?.buf;
                let index = self.part(op.d2)? as u64;
                let len = self.part(op.d3)? as u64;
                if index + len > self.max() as u64 {
                    traps.report(BIP_0001)?;
                    return Ok(Raw::Bytes(Vec::new()));
                }
                let end = (index + len).min(data.len() as u64);
                Ok(Raw::Bytes(
                    data.get(index as usize..end as usize)
                        .unwrap_or(&[])
                        .to_vec(),
                ))
            }
            Mode::None => Err(ProgramError::OperandType.into()),
        }
    }

    /// `Operand.GetDataLen(write)`
    pub fn data_len(&self, traps: &mut Traps, op: &Operand, write: bool) -> Result<u32> {
        Ok(match op.mode {
            Mode::None => 0,
            Mode::RegAb | Mode::Imm8 => 1,
            Mode::RegI | Mode::Imm16 => 2,
            Mode::RegL | Mode::Imm32 => 4,
            Mode::IdxImm | Mode::IdxReg | Mode::IdxRegImm if write => 1,
            _ => self.bytes(traps, op)?.len() as u32,
        })
    }

    /// `Operand.GetValueData(len)`; `None` is the overload without a length
    pub fn value(&self, traps: &mut Traps, op: &Operand, len: Option<u32>) -> Result<u32> {
        match self.raw(traps, op)? {
            Raw::Val(v) => {
                let n = self.data_len(traps, op, false)?;
                let m = value_mask(n).map_err(|_| ProgramError::OperandLength)?;
                Ok(v & m)
            }
            Raw::Float(_) => Err(ProgramError::OperandType.into()),
            Raw::Bytes(b) => {
                let n = len.unwrap_or(0) as usize;
                if n == 0 {
                    return Err(ProgramError::OperandLength.into());
                }
                // longer operands shift the upper bytes out
                Ok((0..n.min(4)).fold(0, |v, i| {
                    v | (b.get(i).copied().unwrap_or(0) as u32) << (8 * i)
                }))
            }
        }
    }

    /// `Operand.GetFloatData`
    pub fn float(&self, traps: &mut Traps, op: &Operand) -> Result<f64> {
        match self.raw(traps, op)? {
            Raw::Float(v) => Ok(v),
            _ => Err(ProgramError::OperandType.into()),
        }
    }

    /// `Operand.GetArrayData`
    pub fn bytes(&self, traps: &mut Traps, op: &Operand) -> Result<Vec<u8>> {
        match self.raw(traps, op)? {
            Raw::Bytes(b) => Ok(b),
            _ => Err(ProgramError::OperandType.into()),
        }
    }

    /// `Operand.GetStringData`
    pub fn text(&self, traps: &mut Traps, op: &Operand) -> Result<String> {
        let b = self.bytes(traps, op)?;
        Ok(cp1252_decode(b.split(|&c| c == 0).next().unwrap_or(&[])))
    }

    /// `Operand.SetRawData`
    pub fn set_raw(&mut self, traps: &mut Traps, op: &Operand, data: Raw, len: u32) -> Result<()> {
        let reg = match op.d1 {
            Head::Reg(r) => Ok(r),
            _ => Err(ProgramError::OperandType),
        };
        match op.mode {
            Mode::RegS | Mode::RegAb | Mode::RegI | Mode::RegL => match (reg?, data) {
                (r @ Reg::S(_), Raw::Bytes(b)) => self.set_array(traps, r, &b),
                (Reg::F(i), Raw::Float(v)) => {
                    self.floats[i as usize] = v;
                    Ok(())
                }
                (Reg::Int(i), Raw::Val(v)) => {
                    i.write(&mut self.bytes, v);
                    Ok(())
                }
                _ => Err(ProgramError::OperandType.into()),
            },
            Mode::IdxImm | Mode::IdxReg | Mode::IdxRegImm => {
                let source = match data {
                    Raw::Float(_) => {
                        return Err(ProgramError::OperandType.into());
                    }
                    Raw::Val(v) => Err(v),
                    Raw::Bytes(b) => Ok(b),
                };
                let r = reg?;
                let mut dest = self.array(r)?;
                let mut index = self.part(op.d2)?;
                if op.mode == Mode::IdxRegImm {
                    index = index.wrapping_add(self.part(op.d3)?);
                }
                let source = match source {
                    Ok(b) => b,
                    // C# masks the shift count, so bytes repeat for lengths above 4
                    Err(v) => (0..len).map(|i| v.wrapping_shr(i << 3) as u8).collect(),
                };
                let required = index.wrapping_add(source.len() as u32);
                if required > self.max() {
                    return Ok(traps.report(BIP_0001)?);
                }
                if dest.len() < required as usize {
                    dest.resize(required as usize, 0);
                }
                if (index as i32) < 0 {
                    return Err(ProgramError::OutOfRange.into());
                }
                let at = index as usize;
                dest.get_mut(at..at + source.len())
                    .ok_or(ProgramError::OutOfRange)?
                    .copy_from_slice(&source);
                self.set_array(traps, r, &dest)
            }
            _ => Err(ProgramError::OperandType.into()),
        }
    }

    /// `Operand.SetRawData((EdValueType)value)`
    pub fn set_value(&mut self, traps: &mut Traps, op: &Operand, v: u32) -> Result<()> {
        self.set_raw(traps, op, Raw::Val(v), 1)
    }

    /// `Operand.SetArrayData`
    pub fn set_bytes(&mut self, traps: &mut Traps, op: &Operand, v: Vec<u8>) -> Result<()> {
        if !op.is_reg()? {
            return Err(ProgramError::OperandType.into());
        }
        if op.mode != Mode::RegS {
            return Err(ProgramError::OperandType.into());
        }
        self.set_raw(traps, op, Raw::Bytes(v), 1)
    }

    /// `Operand.SetStringData`: adds a terminating zero, except to an empty string
    pub fn set_text(&mut self, traps: &mut Traps, op: &Operand, s: &str) -> Result<()> {
        let mut b = cp1252_encode(s);
        if b.last().is_some_and(|&c| c != 0) {
            b.push(0);
        }
        self.set_bytes(traps, op, b)
    }

    /// `GetOpArgText`.  Evaluating operands for the trace can itself raise an error.
    pub fn op_text(&self, traps: &mut Traps, op: &Operand) -> Result<String> {
        let n1 = match op.d1 {
            Head::Reg(r) => r.name(),
            _ => String::new(),
        };
        let name = |p: Part| match p {
            Part::Reg(r) => r.name(),
            _ => String::new(),
        };
        let (n2, n3) = (name(op.d2), name(op.d3));
        let prefix = match op.mode {
            Mode::None => return Ok(String::new()),
            Mode::RegS => {
                return Ok(match self.raw(traps, op)? {
                    Raw::Bytes(b) => format!("{n1}: {}", string_text(&b)),
                    Raw::Float(v) => format!("{n1}: {}", format_f64(v)),
                    Raw::Val(_) => String::new(),
                })
            }
            Mode::RegAb | Mode::RegI | Mode::RegL => {
                return Ok(format!("{n1}: ${:X}", self.value(traps, op, None)?))
            }
            Mode::Imm8 => return Ok(format!("#${:X}.B", self.value(traps, op, None)?)),
            Mode::Imm16 => return Ok(format!("#${:X}.I", self.value(traps, op, None)?)),
            Mode::Imm32 => return Ok(format!("#${:X}.L", self.value(traps, op, None)?)),
            Mode::ImmStr => "#".to_string(),
            Mode::IdxImm => format!("{n1}[#${:X}]: ", self.part(op.d2)?),
            Mode::IdxReg => format!("{n1}[{n2}: ${:X}]: ", self.part(op.d2)?),
            Mode::IdxRegImm => format!(
                "{n1}[{n2}: ${:X},#${:X}]: ",
                self.part(op.d2)?,
                self.part(op.d3)?
            ),
            Mode::IdxImmLenImm => {
                format!("{n1}[#{:X}],#${:X}: ", self.part(op.d2)?, self.part(op.d3)?)
            }
            Mode::IdxImmLenReg => format!(
                "{n1}[#{:X}],{n3}: #${:X}: ",
                self.part(op.d2)?,
                self.part(op.d3)?
            ),
            Mode::IdxRegLenImm => format!(
                "{n1}[{n2}: ${:X}],#${:X}: ",
                self.part(op.d2)?,
                self.part(op.d3)?
            ),
            Mode::IdxRegLenReg => format!(
                "{n1}[{n2}: ${:X}],{n3}: #${:X}: ",
                self.part(op.d2)?,
                self.part(op.d3)?
            ),
        };
        Ok(prefix + &string_text(&self.bytes(traps, op)?))
    }
}

/// `GetStringText`
fn string_text(b: &[u8]) -> String {
    let Some((last, head)) = b.split_last() else {
        return "{ }".into();
    };
    if *last == 0 && head.iter().all(|&c| matches!(c, 9 | 10 | 13 | 32..=126)) {
        return format!("\"{}\"", cp1252_decode(head));
    }
    format!(
        "{{{}}}",
        b.iter()
            .map(|c| format!("${c:X}.B"))
            .collect::<Vec<_>>()
            .join(",")
    )
}
