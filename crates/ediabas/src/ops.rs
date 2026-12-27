//! Instruction decoding and the BEST/1 opcodes (`EdOperations.cs`).

use crate::ctx::{LogLevel, TRAP_BITS};
use crate::dotnet::{cp1252_encode, format_f64, len16, to_byte_hex, upper};
use crate::ediabas::{Ediabas, UserFile};
use crate::error::{Error, ErrorCode, Result};
use crate::format::{
    hex_to_bytes, round_significant, string_to_float, string_to_value, value_to_bcd,
};
use crate::format::{ResultData, ResultType, Value};
use crate::iface::NO_VOLTAGE;
use crate::names::{combine, real_file_name, GRP_EXT, PRG_EXT};
use crate::program::{Program, Seek};
use crate::vm::{Machine, Mode, Operand, Part, Raw, Reg};
use chrono::{Datelike, NaiveDateTime, Timelike};
use ediabas_kernel::{self as alu, AluError, AluOp, BadLength, Cond, Flags};
use std::time::Duration;

const BIP: fn(u32) -> ErrorCode = ErrorCode::bip;
const NO_INTERFACE: ErrorCode = ErrorCode::ifh(56);

/// Mnemonics by opcode; `*` marks opcodes whose first argument is a pc relative address.
const MNEMONICS: [&str; 0xB8] = [
    "move", "clear", "comp", "subb", "adds", "mult", "divs", "and", "or", "xor", "not", "*jump",
    "*jtsr", "ret", "*jc", "*jae", "*jz", "*jnz", "*jv", "*jnv", "*jmi", "*jpl", "clrc", "setc",
    "asr", "lsl", "lsr", "asl", "nop", "eoj", "push", "pop", "scmp", "scat", "scut", "slen",
    "spaste", "serase", "xconnect", "xhangup", "xsetpar", "xawlen", "xsend", "xsendf", "xrequf",
    "xstopf", "xkeyb", "xstate", "xboot", "xreset", "xtype", "xvers", "ergb", "ergw", "ergd",
    "ergi", "ergr", "ergs", "a2flt", "fadd", "fsub", "fmul", "fdiv", "ergy", "enewset", "*etag",
    "xreps", "gettmr", "settmr", "sett", "clrt", "*jt", "*jnt", "addc", "subc", "break", "clrv",
    "eerr", "popf", "pushf", "atsp", "swap", "setspc", "srevrs", "stoken", "parb", "parw", "parl",
    "pars", "fclose", "*jg", "*jge", "*jl", "*jle", "*ja", "*jbe", "fopen", "fread", "freadln",
    "fseek", "fseekln", "ftell", "ftellln", "a2fix", "fix2flt", "parr", "test", "wait", "date",
    "time", "xbatt", "tosp", "xdownl", "xgetport", "xignit", "xloopt", "xprog", "xraw", "xsetport",
    "xsireset", "xstoptr", "fix2hex", "fix2dez", "tabset", "tabseek", "tabget", "strcat", "pary",
    "parn", "ergc", "ergl", "tabline", "xsendr", "xrecv", "xinfo", "flt2a", "setflt", "cfgig",
    "cfgsg", "cfgis", "a2y", "xparraw", "hex2y", "strcmp", "strlen", "y2bcd", "y2hex", "shmset",
    "shmget", "ergsysi", "flt2fix", "iupdate", "irange", "iincpos", "tabseeku", "flt2y4", "flt2y8",
    "y42flt", "y82flt", "plink", "pcall", "fcomp", "plinkv", "ppush", "ppop", "ppushflt",
    "ppopflt", "ppushy", "ppopy", "pjtsr", "tabsetex", "ufix2dez", "generr", "ticks", "waitex",
    "xopen", "xclose", "xcloseex", "xswitch", "xsendex", "xrecvex", "ssize", "tabcols", "tabrows",
];

/// Opcodes without an implementation in the original.
const UNSUPPORTED: [u8; 16] = [
    0x0C, 0x0D, 0x6F, 0x70, 0x78, 0x84, 0x85, 0x86, 0x8D, 0xA0, 0xAF, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4,
];

/// Exception for a first operand that is no register, with the texts of the original
fn invalid_type(op: u8) -> Error {
    let text = match op {
        0x54 => "OpStoken Invalid type",
        0x3B => "OpFadd Invalid type",
        0x55..=0x57 => "OpParl Invalid type",
        0x53 => "OpSpaste: Invalid type",
        0x90 => "OpStrlen:Invalid type",
        0x9D => "Opy42flt: Invalid type",
        0x6E => "OpXbat: Invalid type",
        _ => "",
    };
    if !text.is_empty() {
        return Error::arg("arg0", text);
    }
    let name = MNEMONICS[op as usize];
    let (first, rest) = name.split_at(1);
    let param = if matches!(op, 0x1F | 0x25) {
        "arg0.opData1"
    } else {
        "arg0"
    };
    Error::arg(
        param,
        format_args!("Op{}{rest}: Invalid type", first.to_uppercase()),
    )
}

/// A decoded instruction.
pub(crate) struct Step {
    addr: u32,
    op: u8,
    a0: Operand,
    a1: Operand,
}

/// `Calendar.GetWeekOfYear(time, FirstFourDayWeek, Monday)` of .NET
fn week_of_year(t: NaiveDateTime) -> u8 {
    let day = t.ordinal0() as i64;
    let jan1 = t.weekday().num_days_from_sunday() as i64 - day % 7;
    let mut offset = (1 - jan1 + 14) % 7;
    if offset >= 4 {
        offset -= 7;
    }
    if day >= offset {
        return ((day - offset) / 7 + 1) as u8;
    }
    week_of_year(t - chrono::Duration::days(day + 1))
}

impl UserFile {
    fn read(&mut self) -> Option<u8> {
        let b = *self.data.get(usize::try_from(self.pos).ok()?)?;
        self.pos += 1;
        Some(b)
    }

    /// `ReadFileLine`: a last line without line end is lost
    fn line(&mut self) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            match self.read()? {
                b'\n' => return Some(line),
                b'\r' => {
                    if self.read().is_some_and(|b| b != b'\n') {
                        self.pos -= 1;
                    }
                    return Some(line);
                }
                b => line.push(b),
            }
        }
    }
}

impl Machine {
    /// Reads the instruction at `pc` and moves `pc` behind it.
    pub(crate) fn decode(&mut self, program: &Program) -> Result<Step> {
        let addr = self.pc;
        let mut pc = addr as usize;
        let b = program.read(pc, 2)?;
        pc += 2;
        let op = b[0];
        let Some(name) = MNEMONICS.get(op as usize) else {
            return Err(Error::arg("opCodeVal", "executeJob: Opcode out of range"));
        };
        let mut a0 = Operand::decode(program, &mut pc, b[1] >> 4)?;
        let a1 = Operand::decode(program, &mut pc, b[1] & 15)?;
        self.pc = pc as u32;
        if name.starts_with('*') && a0.mode == Mode::Imm32 {
            if let crate::vm::Head::Imm(v) = &mut a0.d1 {
                *v = v.wrapping_add(self.pc);
            }
        }
        Ok(Step { addr, op, a0, a1 })
    }
}

impl Ediabas {
    /// Executes a decoded instruction.
    pub(crate) fn step(&mut self, s: Step) -> Result<()> {
        let name = MNEMONICS[s.op as usize].trim_start_matches('*');
        if UNSUPPORTED.contains(&s.op) {
            return Err(Error::arg(name, "executeJob: Function not implemented"));
        }
        self.trace_step('>', s.addr, name, &s)?;
        self.opcode(s.op, &s.a0, &s.a1)?;
        self.trace_step('<', self.vm.pc, name, &s)
    }

    /// `GetOpText` for the trace; reading the operands may raise an error like in the original.
    fn trace_step(&mut self, mark: char, addr: u32, name: &str, s: &Step) -> Result<()> {
        if !self.ctx.log_cached(LogLevel::Info) {
            return Ok(());
        }
        let t0 = self.vm.regs.op_text(&mut self.ctx, &s.a0)?;
        let t1 = self.vm.regs.op_text(&mut self.ctx, &s.a1)?;
        let sep = |sep: &str, t: String| if t.is_empty() { t } else { format!("{sep}{t}") };
        let (t0, t1) = (sep(" ", t0), sep(", ", t1));
        self.ctx.log(LogLevel::Info, || {
            format!("{mark}{addr:08X}: {name}{t0}{t1}")
        });
        Ok(())
    }

    // ---- operand shortcuts -----------------------------------------------------------------------

    fn val(&mut self, op: &Operand, len: u32) -> Result<u32> {
        self.vm.regs.value(&mut self.ctx, op, Some(len))
    }
    /// `GetValueData()` without a length
    fn val0(&mut self, op: &Operand) -> Result<u32> {
        self.vm.regs.value(&mut self.ctx, op, None)
    }
    fn len(&mut self, op: &Operand) -> Result<u32> {
        self.vm.regs.data_len(&mut self.ctx, op, false)
    }
    fn text(&mut self, op: &Operand) -> Result<String> {
        self.vm.regs.text(&mut self.ctx, op)
    }
    fn bytes(&mut self, op: &Operand) -> Result<Vec<u8>> {
        self.vm.regs.bytes(&mut self.ctx, op)
    }
    fn float(&mut self, op: &Operand) -> Result<f64> {
        self.vm.regs.float(&mut self.ctx, op)
    }
    fn put(&mut self, op: &Operand, v: u32) -> Result<()> {
        self.vm.regs.set_value(&mut self.ctx, op, v)
    }
    fn put_float(&mut self, op: &Operand, v: f64) -> Result<()> {
        self.vm.regs.set_raw(&mut self.ctx, op, Raw::Float(v), 1)
    }
    fn put_raw(&mut self, op: &Operand, v: Vec<u8>) -> Result<()> {
        self.vm.regs.set_raw(&mut self.ctx, op, Raw::Bytes(v), 1)
    }
    fn put_bytes(&mut self, op: &Operand, v: Vec<u8>) -> Result<()> {
        self.vm.regs.set_bytes(&mut self.ctx, op, v)
    }
    fn put_text(&mut self, op: &Operand, v: &str) -> Result<()> {
        self.vm.regs.set_text(&mut self.ctx, op, v)
    }
    fn error(&mut self, e: ErrorCode) -> Result<()> {
        self.ctx.set_error(e)
    }
    fn flags(&mut self) -> &mut Flags {
        &mut self.vm.regs.flags
    }

    /// Clears V and derives Z and S from the value now stored in `a0`.
    fn flags_from_operand(&mut self, a0: &Operand) -> Result<()> {
        self.flags().overflow = false;
        self.update_from_operand(a0)
    }

    fn update_from_operand(&mut self, a0: &Operand) -> Result<()> {
        let v = self.val0(a0)?;
        let n = self.len(a0)?;
        Ok(self.flags().update(v, n)?)
    }

    /// Common length of both operands (`GetArgsValueLength`) and their values.
    fn pair(&mut self, a0: &Operand, a1: &Operand) -> Result<(u32, u32, u32)> {
        let n = self.vm.regs.data_len(&mut self.ctx, a0, true)?;
        Ok((n, self.val(a0, n)?, self.val(a1, n)?))
    }

    fn put_logic(&mut self, a0: &Operand, v: u32, n: u32) -> Result<()> {
        self.put(a0, v)?;
        Ok(self.flags().after_logic(v, n)?)
    }

    /// Stores the result of a floating point operation.  An unmasked error is raised twice, because
    /// the original raises it inside a `try` block whose handler raises it again.
    fn put_float_result(&mut self, a0: &Operand, v: f64) -> Result<()> {
        if !v.is_finite() && self.error(BIP(11)).is_err() {
            self.error(BIP(11))?;
        }
        self.put_float(a0, v)
    }

    /// Length and value of the integer conversions: arrays count as one byte
    fn conv(&mut self, a1: &Operand, name: &str) -> Result<(u32, u32)> {
        let n = if a1.is_array() || a1.mode == Mode::None {
            1
        } else {
            self.len(a1)?
        };
        let v = self.val(a1, n)?;
        if !matches!(n, 1 | 2 | 4) {
            return Err(Error::arg("len", format_args!("{name}: Invalid length")));
        }
        Ok((n, v))
    }

    /// Job argument number `a1` (1 based) if it exists and is not empty
    fn argument(&mut self, a1: &Operand) -> Result<Option<String>> {
        let pos = self.val0(a1)?.wrapping_sub(1);
        let arg = self
            .inputs
            .active()
            .strings
            .get(pos as usize)
            .filter(|a| !a.is_empty())
            .cloned();
        if arg.is_some() {
            self.flags().zero = false;
        }
        Ok(arg)
    }

    fn clear_flags_for_argument(&mut self) {
        self.vm.regs.flags = Flags {
            zero: true,
            ..Default::default()
        };
    }

    fn int_result(
        &mut self,
        t: ResultType,
        a0: &Operand,
        a1: &Operand,
        n: u32,
        f: fn(u32) -> i64,
    ) -> Result<()> {
        // the name is evaluated first
        let name = self.text(a0)?;
        let v = f(self.val(a1, n)?);
        self.job
            .results
            .insert(upper(&name), ResultData::new(t, name, Value::Int(v)));
        Ok(())
    }

    fn pop(&mut self, n: u32) -> Result<u32> {
        if self.vm.stack.len() < n as usize {
            self.error(BIP(5))?;
            return Ok(0);
        }
        Ok((0..n).fold(0, |v, _| v << 8 | self.vm.stack.pop().unwrap_or(0) as u32))
    }

    fn push(&mut self, v: u32, n: u32) {
        self.vm
            .stack
            .extend((0..n).map(|i| v.checked_shr(8 * i).unwrap_or(0) as u8));
    }

    /// Index of `spaste`/`serase`
    fn edit_index(&self, a0: &Operand, name: &str) -> Result<(Reg, u32)> {
        let r = a0.reg(name)?;
        match (a0.mode, a0.d2) {
            (Mode::IdxImm, Part::Imm(v)) => Ok((r, v)),
            (Mode::IdxReg, Part::Reg(i)) => Ok((r, self.vm.regs.int(i)?)),
            _ => Err(Error::arg(
                "arg0.AddrMode",
                format_args!("{name}: Invalid mode"),
            )),
        }
    }

    fn user_file(&mut self, handle: u32) -> Result<Option<&mut UserFile>> {
        let i = handle as usize;
        if self.job.files.get(i).is_none_or(|f| f.is_none()) {
            self.error(BIP(6))?;
            return Ok(None);
        }
        Ok(self.job.files[i].as_mut())
    }

    /// Is a connected interface available?  Otherwise IFH-0056 is raised.
    fn connected(&mut self) -> Result<bool> {
        let ok = self.iface.as_ref().is_some_and(|i| i.connected(&self.ctx));
        if !ok {
            self.error(NO_INTERFACE)?;
        }
        Ok(ok)
    }

    fn has_interface(&mut self) -> Result<bool> {
        if self.iface.is_none() {
            self.error(NO_INTERFACE)?;
        }
        Ok(self.iface.is_some())
    }

    fn select_table(&mut self, name: &str) -> Result<bool> {
        let Some(t) = self.table_set() else {
            self.job.table_index = 0;
            return Ok(false);
        };
        let found = t.index_of(name);
        if let Some(i) = found {
            t.index_table(i)?;
        }
        self.job.table_index = found.unwrap_or(t.tables.len().wrapping_sub(1)) as i32;
        Ok(found.is_some())
    }

    /// Common end of `tabset` and `tabsetex`; `last` is the previously selected table and row
    fn finish_table(&mut self, found: bool, index: i32, last: (i32, i32)) -> Result<()> {
        if !found {
            self.error(BIP(10))?;
        }
        self.job.table_index = index;
        self.job.table_row = if index == last.0 { last.1 } else { -1 };
        Ok(())
    }

    fn tabset(&mut self, a0: &Operand) -> Result<()> {
        let last = (self.job.table_index, self.job.table_row);
        self.close_table_file();
        let base = self.base.clone();
        if let Some(b) = &base {
            self.set_table_file(b)?;
        }
        let name = self.text(a0)?;
        let mut found = self.select_table_index(&name)?;
        if found.is_err() && base.is_some() {
            self.close_table_file();
            let name = self.text(a0)?;
            found = self.select_table_index(&name)?;
        }
        self.finish_table(found.is_ok(), found.unwrap_or_else(|i| i), last)
    }

    /// `GetTableIndex`: `Err` holds the index used when the table does not exist
    fn select_table_index(&mut self, name: &str) -> Result<Result<i32, i32>> {
        let old = self.job.table_index;
        let found = self.select_table(name)?;
        let i = std::mem::replace(&mut self.job.table_index, old);
        Ok(if found { Ok(i) } else { Err(i) })
    }

    fn tabsetex(&mut self, a0: &Operand, a1: &Operand) -> Result<()> {
        let last = (self.job.table_index, self.job.table_row);
        let file = self.text(a1)?;
        if !file.is_empty() {
            let paths =
                [PRG_EXT, GRP_EXT].map(|e| combine(&self.ctx.ecu_path, &format!("{file}{e}")));
            let exact = paths.iter().find(|p| std::path::Path::new(p).is_file());
            let path = exact.or_else(|| {
                paths
                    .iter()
                    .find(|p| Program::open(p, &self.file_names).is_some())
            });
            let missing = |e: &mut Self| {
                e.ctx.log(LogLevel::Error, || {
                    format!("OpTabsetex: File not found '{file}'")
                });
                e.error(ErrorCode::sys(2))
            };
            let Some(path) = path else {
                return missing(self);
            };
            self.close_table_file();
            let Some(f) = Program::open(path, &self.file_names) else {
                return missing(self);
            };
            if self.set_table_file(&f).is_err() {
                return missing(self);
            }
        }
        let name = self.text(a0)?;
        let found = self.select_table_index(&name)?;
        self.finish_table(found.is_ok(), found.unwrap_or_else(|i| i), last)
    }

    fn tabseek(&mut self, a0: &Operand, a1: &Operand, by_value: bool) -> Result<()> {
        let index = self.job.table_index;
        if index < 0 {
            return self.error(BIP(10));
        }
        let column = self.text(a0)?;
        let (text, value) = if by_value {
            (String::new(), self.val0(a1)?)
        } else {
            (self.text(a1)?, 0)
        };
        let key = if by_value {
            Seek::Value(value)
        } else {
            Seek::Text(&text)
        };
        let (row, found) = match self.table_set() {
            Some(t) => t.seek(index, &column, key)?,
            None => (-1, false),
        };
        if row < 0 {
            return self.error(BIP(10));
        }
        self.job.table_row = row;
        self.flags().zero = !found;
        Ok(())
    }

    fn tabget(&mut self, a0: &Operand, a1: &Operand) -> Result<()> {
        if self.job.table_index < 0 {
            return self.error(BIP(10));
        }
        let (index, row) = (self.job.table_index, self.job.table_row);
        let name = self.text(a1)?;
        self.ctx.log(LogLevel::Info, || {
            format!("GetTableEntry: TabIdx={index}, RowIdx={row}, Col='{name}'")
        });
        let mut column_invalid = false;
        let mut problem = "Table invalid";
        let mut entry = None;
        if let Some((t, rows)) = self
            .table_set()
            .and_then(|t| t.get(index).map(|i| i.rows).map(|r| (t, r)))
        {
            match t.column(index, &name) {
                None => {
                    column_invalid = true;
                    problem = "Column invalid";
                }
                Some(_) if row < 0 || row as i64 >= rows as i64 => problem = "Row invalid",
                Some(c) => entry = Some(t.entry(index, row, c)?),
            }
        }
        match entry {
            Some(e) => {
                self.ctx
                    .log(LogLevel::Info, || format!("GetTableEntry: Entry='{e}'"));
                self.put_text(a0, &e)
            }
            None => {
                self.ctx
                    .log(LogLevel::Info, || format!("GetTableEntry: {problem}"));
                if row < 0 && !column_invalid {
                    // the table has changed: garbage in EDIABAS, but no error
                    return self.put_text(a0, "");
                }
                self.error(BIP(10))
            }
        }
    }

    fn tabline(&mut self, a0: &Operand) -> Result<()> {
        if self.job.table_index < 0 {
            return self.error(BIP(10));
        }
        let line = self.val0(a0)?;
        let index = self.job.table_index;
        let (row, found) = match self.table_set().and_then(|t| t.get(index)) {
            None => (-1, false),
            Some(t) if line >= t.rows => (t.rows.wrapping_sub(1) as i32, false),
            Some(_) => (line as i32, true),
        };
        if row < 0 {
            self.error(BIP(10))?;
        }
        self.job.table_row = row;
        self.flags().zero = !found;
        Ok(())
    }

    /// `atoy`
    fn a2y(&mut self, a0: &Operand, a1: &Operand) -> Result<()> {
        let mut out = Vec::new();
        let text = self.text(a1)?;
        if !text.is_empty() {
            let allowed = |c: char| c.is_ascii_hexdigit() || matches!(c, ' ' | ';' | ',');
            let text = text.split(|c| !allowed(c)).next().unwrap_or("");
            'all: for field in text.split([',', ';']) {
                if field.trim_matches(' ').is_empty() {
                    out.resize(out.len() + field.len() + 1, 0);
                    continue;
                }
                for part in field.split(' ').filter(|p| !p.is_empty()) {
                    match to_byte_hex(part) {
                        Some(b) => out.push(b),
                        None => break 'all,
                    }
                }
            }
        }
        self.put_bytes(a0, out)
    }

    /// `rtoa`: the text is cut after `floatPrecision` digits, an exponent gets lost
    fn flt2a(&mut self, a0: &Operand, a1: &Operand) -> Result<()> {
        let v = self.float(a1)?;
        let text = format_f64(round_significant(v, self.vm.float_precision)?);
        let mut digits = 0;
        let end = text.char_indices().find(|(_, c)| {
            digits += c.is_ascii_digit() as u32;
            c.is_ascii_digit() && digits >= self.vm.float_precision
        });
        let cut = end.map_or(text.as_str(), |(i, _)| &text[..=i]);
        self.put_text(a0, cut)
    }

    /// `flt2y4`, `flt2y8`
    fn flt2y(&mut self, a0: &Operand, a1: &Operand, n: u32, name: &str) -> Result<()> {
        let r = a0.reg(name)?;
        let mut dest = self.vm.regs.array(r)?;
        let start = a0.d2.cast()?;
        if start.wrapping_add(n) > self.vm.regs.max() {
            return self.error(BIP(1));
        }
        let end = (start + n) as usize;
        if dest.len() < end {
            dest.resize(end, 0);
        }
        let v = self.float(a1)?;
        let b = if n == 4 {
            (v as f32).to_le_bytes().to_vec()
        } else {
            v.to_le_bytes().to_vec()
        };
        dest[start as usize..end].copy_from_slice(&b);
        self.vm.regs.set_array(&mut self.ctx, r, &dest)
    }

    fn fopen(&mut self, a0: &Operand, a1: &Operand) -> Result<()> {
        let name = self.text(a1)?;
        let mut handle = u32::MAX;
        if !std::path::Path::new(&name).is_file() {
            self.error(BIP(6))?;
        } else {
            let data = real_file_name(&name, &self.file_names).and_then(|p| std::fs::read(p).ok());
            // empty files cannot be mapped
            match data.filter(|d| !d.is_empty()) {
                None => self.error(BIP(6))?,
                Some(data) => match self.job.files.iter().position(Option::is_none) {
                    Some(i) => {
                        self.job.files[i] = Some(UserFile { data, pos: 0 });
                        handle = i as u32;
                    }
                    None => {
                        // raised twice like the floating point errors
                        if self.error(BIP(6)).is_err() {
                            self.error(BIP(6))?;
                        }
                    }
                },
            }
        }
        self.put(a0, handle)?;
        Ok(self.flags().update(handle, 1)?)
    }

    /// `xsetpar`
    fn xsetpar(&mut self, a0: &Operand) -> Result<()> {
        if !self.connected()? {
            return Ok(());
        }
        let b = self.bytes(a0)?;
        let size = match b.get(1) {
            Some(0) => 2,
            Some(1) => 4,
            Some(0xFF) => 1,
            _ => 0,
        };
        let par = if size > 0 && b.len() % size == 0 {
            b.chunks(size)
                .map(|c| c.iter().rev().fold(0, |v, &x| v << 8 | x as u32))
                .collect()
        } else {
            Vec::new()
        };
        self.iface
            .as_mut()
            .map_or(Ok(()), |i| i.set_comm_parameter(&mut self.ctx, Some(par)))
    }

    fn put_voltage(&mut self, a0: &Operand, v: i64) -> Result<()> {
        if v != NO_VOLTAGE {
            self.put(a0, v as u32)
        } else {
            Ok(())
        }
    }

    fn put_optional(&mut self, a0: &Operand, v: Option<Vec<u8>>) -> Result<()> {
        v.map_or(Ok(()), |v| self.put_raw(a0, v))
    }

    /// Calls the opcode; most of them require a register as first operand.
    fn opcode(&mut self, op: u8, a0: &Operand, a1: &Operand) -> Result<()> {
        const NO_REGISTER_CHECK: [(u8, u8); 31] = [
            (0x02, 0x02),
            (0x0B, 0x17),
            (0x1C, 0x1E),
            (0x20, 0x20),
            (0x26, 0x29),
            (0x2B, 0x2B),
            (0x2D, 0x2D),
            (0x30, 0x31),
            (0x34, 0x39),
            (0x3F, 0x42),
            (0x44, 0x48),
            (0x4B, 0x4F),
            (0x52, 0x52),
            (0x59, 0x5F),
            (0x63, 0x64),
            (0x6A, 0x6B),
            (0x74, 0x74),
            (0x76, 0x77),
            (0x7B, 0x7D),
            (0x81, 0x83),
            (0x88, 0x88),
            (0x8B, 0x8B),
            (0x8F, 0x8F),
            (0x93, 0x93),
            (0x95, 0x95),
            (0x97, 0x9A),
            (0x9F, 0x9F),
            (0xA1, 0xAA),
            (0xAC, 0xAC),
            (0xAE, 0xAE),
            (0xB6, 0xB7),
        ];
        if !NO_REGISTER_CHECK.iter().any(|r| (r.0..=r.1).contains(&op)) && !a0.is_reg()? {
            return Err(invalid_type(op));
        }
        match op {
            // ---- data movement -----------------------------------------------------------------
            0x00 => self.op_move(a0, a1),
            0x01 => {
                match a0.reg("OpClear")? {
                    Reg::Int(i) => i.write(&mut self.vm.regs.bytes, 0),
                    Reg::F(i) => self.vm.regs.floats[i as usize] = 0.0,
                    Reg::S(i) => {
                        let s = &mut self.vm.regs.strings[i as usize];
                        s.buf.fill(0);
                        s.len = 0;
                    }
                }
                self.vm.regs.flags = Flags {
                    zero: true,
                    ..Default::default()
                };
                Ok(())
            }
            0x1E => {
                let v = self.val0(a0)?;
                let n = self.len(a0)?;
                self.push(v, n);
                Ok(())
            }
            0x1F | 0x50 => {
                if a0.is_array() {
                    return Err(Error::arg(
                        "arg0",
                        if op == 0x50 {
                            "OpAtsp: Invalid data type"
                        } else {
                            "OpPop: Invalid data type"
                        },
                    ));
                }
                let n = self.len(a0)?;
                if op == 0x1F {
                    let v = self.pop(n)?;
                    return self.put_logic(a0, v, n);
                }
                let pos = self.val0(a1)?;
                let mut v = 0;
                if self.vm.stack.len() < n as usize {
                    self.error(BIP(5))?;
                } else {
                    let index = pos.wrapping_sub(n) as usize;
                    for i in index..index + n as usize {
                        let at = self
                            .vm
                            .stack
                            .len()
                            .checked_sub(i + 1)
                            .ok_or_else(crate::iface::index_error)?;
                        v = v << 8 | self.vm.stack[at] as u32;
                    }
                }
                self.put(a0, v)?;
                Ok(self.flags().update(v, n)?)
            }
            0x4E => {
                let v = self.pop(4)?;
                self.vm.regs.flags = Flags::from_value(v);
                Ok(())
            }
            0x4F => {
                let v = self.vm.regs.flags.to_value();
                self.push(v, 4);
                Ok(())
            }
            // ---- arithmetic and logic ------------------------------------------------------------
            0x02..=0x0A | 0x49 | 0x4A | 0x6A | 0x18..=0x1B => {
                let alu_op = match op {
                    0x02 => AluOp::Comp,
                    0x03 => AluOp::Subb,
                    0x04 => AluOp::Adds,
                    0x05 => AluOp::Mult,
                    0x06 => AluOp::Divs,
                    0x07 => AluOp::And,
                    0x08 => AluOp::Or,
                    0x09 => AluOp::Xor,
                    0x0A => AluOp::Not,
                    0x49 => AluOp::Addc,
                    0x4A => AluOp::Subc,
                    0x6A => AluOp::Test,
                    0x18 => AluOp::Asr,
                    0x19 => AluOp::Lsl,
                    0x1A => AluOp::Lsr,
                    _ => AluOp::Asl,
                };
                let (n, v0, v1) = if alu_op == AluOp::Not {
                    let v = self.val0(a0)?;
                    (self.len(a0)?, v, 0)
                } else {
                    self.pair(a0, a1)?
                };
                let out = match alu::alu(alu_op, self.vm.regs.flags, v0, v1, n) {
                    Ok(out) => out,
                    Err(AluError::Division) => return self.ctx.raise_error(BIP(7)),
                    Err(AluError::BadLength) => {
                        // Not an integer operand.  The original computes and stores first, and the
                        // store (or the length check of `mult` and `asr`) is what fails.
                        match alu_op {
                            AluOp::Mult => {
                                let e = Error::arg("len", "OpMult: Invalid length");
                                return Err(Error::wrap("OpMult mult failure", e));
                            }
                            AluOp::Asr
                                if alu::shift_right_arith(self.flags(), v0, v1 as i32, n)
                                    .is_err() =>
                            {
                                return Err(Error::arg("len", "OpAsr: Invalid length"));
                            }
                            AluOp::Comp | AluOp::Test => {}
                            _ => self.put(a0, 0)?,
                        }
                        return Err(BadLength.into());
                    }
                };
                if alu_op == AluOp::Divs {
                    self.vm.regs.flags = out.flags;
                }
                if let Some(v) = out.first {
                    self.put(a0, v)?;
                }
                self.vm.regs.flags = out.flags;
                if let Some(v) = out.second {
                    if a1.is_reg()? {
                        self.vm.regs.set_raw(&mut self.ctx, a1, Raw::Val(v), n)?;
                    }
                }
                Ok(())
            }
            // ---- flags and jumps -------------------------------------------------------------------
            0x16 => self.set_flag(|f| f.carry = false),
            0x17 => self.set_flag(|f| f.carry = true),
            0x4C => self.set_flag(|f| f.overflow = false),
            0x0B => self.jump(a0, true),
            0x0E..=0x15 | 0x5A..=0x5F => {
                let cond = match op {
                    0x0E => Cond::C,
                    0x0F => Cond::Ae,
                    0x10 => Cond::Z,
                    0x11 => Cond::Nz,
                    0x12 => Cond::V,
                    0x13 => Cond::Nv,
                    0x14 => Cond::Mi,
                    0x15 => Cond::Pl,
                    0x5A => Cond::G,
                    0x5B => Cond::Ge,
                    0x5C => Cond::L,
                    0x5D => Cond::Le,
                    0x5E => Cond::A,
                    _ => Cond::Be,
                };
                self.jump(a0, alu::branch(cond, self.vm.regs.flags))
            }
            0x47 | 0x48 => {
                let test = if a1.mode == Mode::None {
                    None
                } else {
                    Some(self.val(a1, 1)?)
                };
                let is_jnt = op == 0x48;
                self.jump(
                    a0,
                    alu::trap_detected(self.ctx.trap_bit, test, is_jnt) != is_jnt,
                )
            }
            0x41 => {
                if !self.inputs.results.is_empty() {
                    let name = upper(&self.text(a1)?);
                    let wanted = self.inputs.results.contains(&name);
                    return self.jump(a0, !wanted);
                }
                Ok(())
            }
            0x1C => Ok(()),
            0x1D => {
                if a0.mode != Mode::None {
                    self.job.status = self.text(a0)?;
                }
                self.job.end = true;
                Ok(())
            }
            // ---- strings -------------------------------------------------------------------------------
            0x20 => {
                let same = self.bytes(a0)? == self.bytes(a1)?;
                self.set_flag(|f| f.zero = same)
            }
            0x21 => {
                let mut b = self.bytes(a0)?;
                b.extend(self.bytes(a1)?);
                if b.len() as u64 > self.vm.regs.max() as u64 {
                    return self.error(BIP(1));
                }
                self.put_raw(a0, b)
            }
            0x22 => {
                let mut b = self.bytes(a0)?;
                let n = self.val0(a1)? as usize;
                b.truncate(b.len().saturating_sub(n));
                self.put_bytes(a0, b)
            }
            0x23 => {
                let n = self.len(a1)?;
                self.put(a0, n)?;
                self.flags_from_operand(a0)
            }
            0x24 => {
                let (r, start) = self.edit_index(a0, "OpSpaste")?;
                let mut dest = self.vm.regs.array(r)?;
                let src = self.bytes(a1)?;
                if start >= self.vm.regs.max() {
                    return self.error(BIP(1));
                }
                let at = start as usize;
                if at < dest.len() {
                    dest.splice(at..at, src);
                    if dest.len() as u64 > self.vm.regs.max() as u64 {
                        return self.error(BIP(1));
                    }
                    return self.vm.regs.set_array(&mut self.ctx, r, &dest);
                }
                Ok(())
            }
            0x25 => {
                let (r, start) = self.edit_index(a0, "OpSerase")?;
                let b = self.vm.regs.array(r)?;
                let end = start.wrapping_add(self.val0(a1)?);
                let kept: Vec<u8> = (0u32..)
                    .zip(b)
                    .filter(|(i, _)| *i < start || *i >= end)
                    .map(|p| p.1)
                    .collect();
                self.vm.regs.set_array(&mut self.ctx, r, &kept)
            }
            0x51 => {
                let r = a0.reg("OpSwap")?;
                self.vm.regs.buffer(r)?;
                let (start, n) = (a0.d2.cast()?, a0.d3.cast()?);
                if start.wrapping_add(n) > self.vm.regs.max() {
                    return self.error(BIP(1));
                }
                let buf = self.vm.regs.buffer(r)?;
                buf[start as usize..(start + n) as usize].reverse();
                Ok(())
            }
            0x52 => {
                self.vm.token_separator = self.text(a0)?;
                self.vm.token_index = self.val0(a1)?;
                Ok(())
            }
            0x53 => {
                let mut b = self.bytes(a0)?;
                b.reverse();
                self.put_bytes(a0, b)
            }
            0x54 => {
                let mut token = None;
                if !self.vm.token_separator.is_empty() {
                    let s = self.text(a1)?;
                    let sep: Vec<char> = self.vm.token_separator.chars().collect();
                    let index = (self.vm.token_index as usize).checked_sub(1);
                    token = index.and_then(|i| s.split(&sep[..]).nth(i).map(String::from));
                }
                if let Some(t) = &token {
                    self.put_text(a0, t)?;
                }
                self.set_flag(|f| f.zero = token.is_none())
            }
            0x7E => {
                let n = self.len(a0)?;
                let s1 = self.text(a0)?;
                let mut s2 = self.text(a1)?;
                let max = self.vm.regs.max();
                if n as u64 + len16(&s2) as u64 > max as u64 {
                    let keep = max.wrapping_sub(n) as i32;
                    if keep < 0 {
                        return Err(Error::msg(format!(
                            "length ('{keep}') must be a non-negative value. (Parameter 'length')\nActual value was {keep}."
                        )));
                    }
                    s2 = s2.chars().take(keep as usize).collect();
                }
                self.put_text(a0, &(s1 + &s2))
            }
            0x8F => {
                let differ = self.text(a0)? != self.text(a1)?;
                self.set_flag(|f| f.zero = differ)
            }
            0x90 => {
                let n = len16(&self.text(a1)?) as u32;
                self.put(a0, n)?;
                let size = self.len(a0)?;
                Ok(self.flags().after_logic(n, size)?)
            }
            0x8E => {
                let b = hex_to_bytes(&self.text(a1)?);
                self.flags().carry = false;
                self.put_bytes(a0, b)
            }
            0x8C => self.a2y(a0, a1),
            0x91 => {
                let s: String = self.bytes(a1)?.iter().map(|&b| value_to_bcd(b)).collect();
                self.put_text(a0, &s)
            }
            0x92 => {
                let s: String = self.bytes(a1)?.iter().map(|b| format!("{b:02X}")).collect();
                self.put_text(a0, &s)
            }
            0xB5 => {
                let n = self.vm.regs.array_size;
                self.put(a0, n)
            }
            // ---- numbers -------------------------------------------------------------------------------
            0x3A => {
                let (v, valid) = string_to_float(&self.text(a1)?);
                if !valid {
                    let compat = self
                        .ctx
                        .config_for_sgbd("CompatMode")
                        .map_or(0, |c| string_to_value(c).0);
                    if compat as i32 == 0 {
                        return self.ctx.raise_error(BIP(11));
                    }
                }
                self.put_float(a0, v)
            }
            0x3B..=0x3E => {
                let (x, y) = (self.float(a0)?, self.float(a1)?);
                let v = match op {
                    0x3B => x + y,
                    0x3C => x - y,
                    0x3D => x * y,
                    _ => x / y,
                };
                self.put_float_result(a0, v)
            }
            0x67 => {
                let v = string_to_value(&self.text(a1)?).0;
                let v = if v > i32::MAX as i64 {
                    u32::MAX
                } else {
                    v.max(i32::MIN as i64) as u32
                };
                self.put(a0, v)?;
                self.set_flag(|f| (f.zero, f.sign, f.overflow) = (false, false, false))
            }
            0x68 => {
                let v = self.val0(a1)?;
                let v = match self.len(a1)? {
                    1 => v as i8 as f64,
                    2 => v as i16 as f64,
                    4 => v as i32 as f64,
                    _ => return Err(Error::arg("len", "OpFix2flt: Invalid length")),
                };
                self.put_float(a0, v)
            }
            0x79 => {
                let (n, v) = self.conv(a1, "OpFix2hex")?;
                self.put_text(a0, &format!("0x{v:0width$X}", width = 2 * n as usize))
            }
            0x7A => {
                let s = match self.conv(a1, "OpFix2dez")? {
                    (1, v) => (v as i8).to_string(),
                    (2, v) => (v as i16).to_string(),
                    (_, v) => (v as i32).to_string(),
                };
                self.put_text(a0, &s)
            }
            0xAB => {
                let s = match self.conv(a1, "OpUfix2dez")? {
                    (1, v) => (v as u8).to_string(),
                    (2, v) => (v as u16).to_string(),
                    (_, v) => v.to_string(),
                };
                self.put_text(a0, &s)
            }
            0x87 => self.flt2a(a0, a1),
            0x88 => {
                self.vm.float_precision = self.val0(a0)?;
                Ok(())
            }
            0x96 => {
                let v = self.float_cast.to_u32(self.float(a1)?);
                self.put_logic(a0, v, 4)
            }
            0x9B => self.flt2y(a0, a1, 4, "OpFlt2y4"),
            0x9C => self.flt2y(a0, a1, 8, "OpFlt2y8"),
            0x9D | 0x9E => {
                let b = self.bytes(a1)?;
                let short = || {
                    Error::msg(if b.is_empty() {
                        "Index was out of range. Must be non-negative and less than the size of the collection. (Parameter 'startIndex')"
                    } else {
                        "The array starting from the specified index is not long enough to read a value of the specified type. (Parameter 'value')"
                    })
                };
                let v = if op == 0x9D {
                    f32::from_le_bytes(
                        b.get(..4)
                            .and_then(|b| b.try_into().ok())
                            .ok_or_else(short)?,
                    ) as f64
                } else {
                    f64::from_le_bytes(
                        b.get(..8)
                            .and_then(|b| b.try_into().ok())
                            .ok_or_else(short)?,
                    )
                };
                self.put_float(a0, v)
            }
            0xA1 => {
                let (x, y) = (self.float(a0)?, self.float(a1)?);
                if !(x - y).is_finite() {
                    self.flags().carry = true;
                }
                self.set_flag(|f| (f.zero, f.sign, f.overflow) = (x == y, x < y, false))
            }
            // ---- results and arguments -----------------------------------------------------------------
            0x34 => self.int_result(ResultType::B, a0, a1, 1, |v| v as u8 as i64),
            0x35 => self.int_result(ResultType::W, a0, a1, 2, |v| v as u16 as i64),
            0x36 => self.int_result(ResultType::D, a0, a1, 4, |v| v as i64),
            0x37 => self.int_result(ResultType::I, a0, a1, 2, |v| v as i16 as i64),
            0x81 => self.int_result(ResultType::C, a0, a1, 1, |v| v as i8 as i64),
            0x82 => self.int_result(ResultType::L, a0, a1, 4, |v| v as i32 as i64),
            0x38 | 0x39 | 0x3F => {
                let name = self.text(a0)?;
                let (t, v) = match op {
                    0x38 => (ResultType::R, Value::Float(self.float(a1)?)),
                    0x39 => (ResultType::S, Value::Str(self.text(a1)?)),
                    _ => (ResultType::Y, Value::Bin(self.bytes(a1)?)),
                };
                self.job
                    .results
                    .insert(upper(&name), ResultData::new(t, name, v));
                Ok(())
            }
            0x40 => {
                if !self.job.results.is_empty() {
                    self.job.sets.push(std::mem::take(&mut self.job.results));
                }
                Ok(())
            }
            0x95 => {
                let name = self.text(a0)?;
                let v = self.val(a1, 2)?;
                if name == "!INITIALISIERUNG" {
                    if let (true, Some(l)) = (v != 0, &mut self.loaded) {
                        l.initialized = false;
                    }
                } else {
                    self.job.sys_results.insert(
                        upper(&name),
                        ResultData::new(ResultType::I, name, Value::Int(v as i64)),
                    );
                }
                Ok(())
            }
            0x55..=0x57 => {
                self.clear_flags_for_argument();
                let v = self
                    .argument(a1)?
                    .map_or(0, |s| string_to_value(&s).0 as u32);
                self.put(a0, v)
            }
            0x69 => {
                self.clear_flags_for_argument();
                let v = self.argument(a1)?.map_or(0.0, |s| string_to_float(&s).0);
                self.put_float(a0, v)
            }
            0x58 => {
                self.flags().zero = true;
                let s = self.argument(a1)?.unwrap_or_default();
                self.put_text(a0, &s)
            }
            0x7F => {
                let b = self.inputs.active().bin.clone();
                self.flags().zero = b.is_empty();
                self.put_bytes(a0, b)
            }
            0x80 => {
                let n = self.inputs.active().strings.len() as u32;
                self.put(a0, n)?;
                self.flags_from_operand(a0)
            }
            // ---- error handling ------------------------------------------------------------------------
            0x43 => {
                let m = self.ctx.trap_mask;
                self.put(a0, m)?;
                self.update_from_operand(a0)
            }
            0x44 => {
                self.ctx.trap_mask = self.val0(a0)?;
                Ok(())
            }
            0x45 => {
                let v = self.val0(a0)?;
                self.ctx.trap_bit = if v == 0 { alu::TRAP_ANY } else { v as i32 };
                Ok(())
            }
            0x46 => {
                self.ctx.trap_bit = -1;
                Ok(())
            }
            0x4B => self.error(BIP(8)),
            0x4D => {
                let bit = self.ctx.trap_bit;
                if bit < 0 {
                    return Ok(());
                }
                self.ctx.raise_error(
                    TRAP_BITS
                        .iter()
                        .find(|t| t.1 == bit)
                        .map_or(BIP(0), |t| t.0),
                )
            }
            0xAC => {
                let e = ErrorCode(self.val0(a0)?);
                self.ctx
                    .raise_error(if e < ErrorCode::run(0) || e > ErrorCode::LAST {
                        BIP(1)
                    } else {
                        e
                    })
            }
            // ---- files ---------------------------------------------------------------------------------
            0x59 => {
                let h = self.val(a0, 1)? as usize;
                match self.job.files.get_mut(h) {
                    Some(f) => *f = None,
                    None => self.error(BIP(6))?,
                }
                Ok(())
            }
            0x60 => self.fopen(a0, a1),
            0x61 => {
                let h = self.val(a1, 1)?;
                let b = self.user_file(h)?.and_then(UserFile::read);
                self.flags().carry = b.is_none();
                self.put(a0, b.unwrap_or(0) as u32)
            }
            0x62 => {
                let h = self.val(a1, 1)?;
                let line = self.user_file(h)?.and_then(UserFile::line);
                self.flags().carry = line.is_none();
                // every byte becomes the character with the same number, which is then encoded
                let s: String = line
                    .unwrap_or_default()
                    .into_iter()
                    .map(char::from)
                    .collect();
                self.put_bytes(a0, cp1252_encode(&s))
            }
            0x63 | 0x64 => {
                let h = self.val(a0, 1)?;
                let n = self.val0(a1)?;
                if let Some(f) = self.user_file(h)? {
                    if op == 0x63 {
                        f.pos = n as u64;
                    } else {
                        f.pos = 0;
                        let _ = (0..n).try_for_each(|_| f.line().map(drop));
                    }
                }
                Ok(())
            }
            0x65 => {
                let h = self.val(a1, 1)?;
                let pos = self.user_file(h)?.map_or(0, |f| f.pos as u32);
                self.put(a0, pos)?;
                Ok(self.flags().update(pos, 4)?)
            }
            0x66 => {
                let h = self.val(a1, 1)?;
                let mut line = 0;
                if let Some(f) = self.user_file(h)? {
                    let pos = std::mem::take(&mut f.pos);
                    while f.line().is_some() {
                        if f.pos >= pos {
                            line += (f.pos == pos) as u32;
                            break;
                        }
                        line += 1;
                    }
                    f.pos = pos;
                }
                self.put(a0, line)?;
                Ok(self.flags().update(line, 4)?)
            }
            // ---- tables --------------------------------------------------------------------------------
            0x7B => self.tabset(a0),
            0x7C => self.tabseek(a0, a1, false),
            0x7D => self.tabget(a0, a1),
            0x83 => self.tabline(a0),
            0x9A => self.tabseek(a0, a1, true),
            0xAA => self.tabsetex(a0, a1),
            0xB6 | 0xB7 => {
                let index = self.job.table_index;
                if index < 0 {
                    return self.put(a0, 0);
                }
                let t = self.table_set().and_then(|t| t.get(index));
                let (columns, rows) = t.map_or((0, 0), |t| (t.columns, t.rows));
                self.put(
                    a0,
                    if op == 0xB6 {
                        columns
                    } else {
                        rows.wrapping_add(1)
                    },
                )
            }
            // ---- configuration, shared memory, time, progress ----------------------------------------------
            0x89 | 0x8A => {
                let name = self.text(a1)?;
                let Some(v) = self.ctx.config_for_sgbd(&name).map(String::from) else {
                    return Ok(());
                };
                if op == 0x89 {
                    return self.put(a0, string_to_value(&v).0 as u32);
                }
                self.put_bytes(a0, cp1252_encode(&v))
            }
            0x8B => {
                let v = self.val0(a1)?.to_string();
                let name = self.text(a0)?;
                self.ctx.set_config_from_job(&name, &v)
            }
            0x93 => {
                let key = upper(&self.text(a0)?);
                let data = self.bytes(a1)?;
                self.ctx.env.set_shared_memory(key, data);
                Ok(())
            }
            0x94 => {
                let key = upper(&self.text(a1)?);
                let data = self.ctx.env.shared_memory(&key);
                self.flags().carry = data.is_none();
                self.put_bytes(a0, data.unwrap_or_default())
            }
            0x6B | 0xAE => {
                let v = self.val0(a0)?;
                let ms = if op == 0x6B { v.wrapping_mul(1000) } else { v } as i32;
                match ms {
                    i32::MIN..=-2 => {
                        let m = "Number must be either non-negative and less than or equal to Int32.MaxValue or -1.";
                        return Err(Error::arg("millisecondsTimeout", m));
                    }
                    -1 => (self.sleep)(Duration::MAX),
                    _ => (self.sleep)(Duration::from_millis(ms as u64)),
                }
                Ok(())
            }
            0x6C => {
                let t = (self.clock)();
                let b = vec![
                    t.day() as u8,
                    t.month() as u8,
                    (t.year() % 100) as u8,
                    week_of_year(t),
                    t.weekday().number_from_monday() as u8,
                ];
                self.put_bytes(a0, b)
            }
            0x6D => {
                let t = (self.clock)();
                self.put_bytes(a0, vec![t.hour() as u8, t.minute() as u8, t.second() as u8])
            }
            0xAD => {
                // DateTime counts from 0001-01-01, 62135596800 s before the Unix epoch
                let ms = (self.clock)().and_utc().timestamp_millis() + 62_135_596_800_000;
                self.put(a0, ms as u32)
            }
            0x97..=0x99 => {
                match op {
                    0x97 => self.job.progress.text = self.text(a0)?,
                    0x98 => {
                        (self.job.progress.range, self.job.progress.pos) =
                            (self.val0(a0)? as i64, -1)
                    }
                    _ => {
                        let v = self.val0(a0)? as i64 + self.job.progress.pos.max(0);
                        self.job.progress.pos = v.min(self.job.progress.range);
                    }
                }
                self.inform_progress();
                Ok(())
            }
            // ---- plugins (ignored) -----------------------------------------------------------------------
            0x9F | 0xA2 => {
                let name = self.text(a0)?;
                if op == 0x9F {
                    self.ctx.log(LogLevel::Info, || {
                        format!("OpPlink: Ignoring plugin '{name}'")
                    });
                } else {
                    let v = self.val0(a1)?;
                    self.ctx.log(LogLevel::Info, || {
                        format!("OpPlinkv: Ignoring plugin '{name}' version {v:04X}")
                    });
                }
                Ok(())
            }
            0xA3..=0xA9 => {
                let name = [
                    "Ppush", "Ppop", "Ppushflt", "Ppopflt", "Ppushy", "Ppopy", "Pjtsr",
                ][op as usize - 0xA3];
                self.ctx
                    .log(LogLevel::Info, || format!("Op{name}: Ignoring"));
                match op {
                    0xA4 => {
                        self.put(a0, 0)?;
                        self.flags().overflow = false;
                        let n = self.len(a0)?;
                        self.flags().update(0, n)?;
                    }
                    0xA6 => {
                        self.put_float(a0, 0.0)?;
                        self.flags().overflow = false;
                    }
                    0xA8 => self.put_bytes(a0, Vec::new())?,
                    _ => {}
                }
                Ok(())
            }
            _ => self.execute_interface(op, a0, a1),
        }
    }

    fn set_flag(&mut self, f: impl FnOnce(&mut Flags)) -> Result<()> {
        f(&mut self.vm.regs.flags);
        Ok(())
    }

    fn jump(&mut self, a0: &Operand, taken: bool) -> Result<()> {
        if taken {
            self.vm.pc = self.val0(a0)?;
        }
        Ok(())
    }

    fn op_move(&mut self, a0: &Operand, a1: &Operand) -> Result<()> {
        if !a0.is_array() || !a1.is_array() {
            let n = self.vm.regs.data_len(&mut self.ctx, a0, true)?;
            let v = self.val(a1, n)?;
            self.put(a0, v)?;
            self.flags().carry = false;
            return Ok(self
                .flags()
                .after_logic(v, if a0.is_array() { 1 } else { n })?);
        }
        match self.vm.regs.raw(&mut self.ctx, a1)? {
            Raw::Bytes(src) if a0.mode == Mode::RegS => {
                let mut dest = self.bytes(a0)?;
                if dest.len() < src.len() {
                    dest.resize(src.len(), 0);
                }
                dest[..src.len()].copy_from_slice(&src);
                self.put_raw(a0, dest)?;
            }
            _ => {
                let again = self.vm.regs.raw(&mut self.ctx, a1)?;
                self.vm.regs.set_raw(&mut self.ctx, a0, again, 1)?;
            }
        }
        self.vm.regs.flags = Flags::default();
        Ok(())
    }

    fn execute_interface(&mut self, op: u8, a0: &Operand, a1: &Operand) -> Result<()> {
        match op {
            0x26 | 0x27 => {
                let Some(i) = &mut self.iface else {
                    let name = if op == 0x26 {
                        "OpXconnect"
                    } else {
                        "OpXhangup"
                    };
                    return Err(Error::arg(
                        "interfaceClass",
                        format_args!("{name}: No communication class present"),
                    ));
                };
                if op == 0x26 {
                    i.connect(&mut self.ctx)?
                } else {
                    i.disconnect(&mut self.ctx)?
                };
                return Ok(());
            }
            0x28 => return self.xsetpar(a0),
            _ => {}
        }
        let needs_connection = matches!(
            op,
            0x29 | 0x2A | 0x2B | 0x2C | 0x2D | 0x32 | 0x33 | 0x42 | 0x75
        );
        if !(if needs_connection {
            self.connected()?
        } else {
            self.has_interface()?
        }) {
            return Ok(());
        }
        // arguments first, so that the interface can be borrowed together with the context
        let (data, value) = match op {
            0x29 | 0x2B => (self.bytes(a0)?, 0),
            0x2A | 0x75 => (self.bytes(a1)?, 0),
            0x42 | 0x74 | 0x77 => (Vec::new(), self.val0(a0)?),
            0x71 => (Vec::new(), self.val0(a1)? & 0xFF),
            0x76 => (self.bytes(a0)?, self.val0(a1)?),
            _ => (Vec::new(), 0),
        };
        if matches!(op, 0x2A | 0x2B)
            && data.first().is_some_and(|b| b & 0xC0 == 0xC0)
            && self
                .iface
                .as_ref()
                .is_some_and(|i| i.needs_functional_addresses())
        {
            let addr = self.functional_addresses();
            if let Some(i) = &mut self.iface {
                i.set_functional_addresses(addr);
            }
        }
        let ctx = &mut self.ctx;
        let Some(i) = &mut self.iface else {
            return Ok(());
        };
        match op {
            0x29 => {
                if data.len() % 2 != 0 {
                    return Err(Error::arg("length", "OpXawlen: Invalid data length"));
                }
                let len: Vec<i16> = data
                    .chunks(2)
                    .map(|c| i16::from_le_bytes([c[0], c[1]]))
                    .collect();
                i.set_comm_answer_len(ctx, &len)
            }
            0x2A => {
                let r = i.transmit_data(ctx, &data)?;
                self.put_optional(a0, r)
            }
            0x2B => i.transmit_frequent(ctx, &data).map(drop),
            0x2C => {
                let r = i.receive_frequent(ctx)?;
                self.put_optional(a0, r)
            }
            0x2D => i.stop_frequent(ctx).map(drop),
            0x2E => {
                let r = i.key_bytes(ctx)?;
                self.put_optional(a0, r)
            }
            0x2F => {
                let r = i.state(ctx)?;
                self.put_optional(a0, r)
            }
            0x30 => i.boot(ctx).map(drop),
            0x31 => i.reset(ctx).map(drop),
            0x32 => {
                let t = i.interface_type().to_string();
                self.put_text(a0, &t)
            }
            0x33 => {
                let v = i.interface_version();
                self.put(a0, v)
            }
            0x42 => {
                i.set_comm_repeats(value);
                Ok(())
            }
            0x6E => {
                let v = i.battery_voltage(ctx)?;
                self.put_voltage(a0, v)
            }
            0x72 => {
                let v = i.ignition_voltage(ctx)?;
                self.put_voltage(a0, v)
            }
            0x71 => {
                let v = i.get_port(value);
                self.put(a0, v as u32)
            }
            0x73 => {
                let v = i.loop_test(ctx)?;
                self.put(a0, v)
            }
            0x74 => {
                i.set_program_voltage(value);
                Ok(())
            }
            0x75 => {
                let r = i.raw_data(ctx, &data)?;
                self.put_optional(a0, r)
            }
            0x76 => {
                i.set_port(data.first().copied().unwrap_or(0) as u32, value);
                Ok(())
            }
            0x77 => {
                i.switch_si_relais(value);
                Ok(())
            }
            _ => Err(Error::arg(
                MNEMONICS[op as usize],
                "executeJob: Function not implemented",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `data/weeks.txt` is written by `OracleHost weeks`: a year per line, a character per day.
    #[test]
    fn week_of_year_like_dotnet() {
        let mut days = 0;
        for line in include_str!("../tests/data/weeks.txt").lines() {
            let (year, weeks) = line.split_once(' ').unwrap();
            let jan1 = chrono::NaiveDate::from_ymd_opt(year.parse().unwrap(), 1, 1)
                .unwrap()
                .and_hms_opt(23, 59, 59)
                .unwrap();
            for (i, c) in weeks.bytes().enumerate() {
                let t = jan1 + chrono::Duration::days(i as i64);
                assert_eq!(week_of_year(t), c - b'0', "{t}");
                days += 1;
            }
        }
        assert_eq!(days, 40542);
    }
}
