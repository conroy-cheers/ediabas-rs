use crate::model::{Env, Exc, RefFlags, BIP_0007};
use crate::reference as il;
use ediabas_kernel::{self as k, AluError, AluOp, Cond, Flags, IntReg};

fn any_flags() -> Flags {
    Flags {
        carry: kani::any(),
        zero: kani::any(),
        sign: kani::any(),
        overflow: kani::any(),
    }
}

fn to_ref(f: Flags) -> RefFlags {
    RefFlags {
        carry: f.carry,
        zero: f.zero,
        sign: f.sign,
        overflow: f.overflow,
    }
}

fn env(flags: Flags) -> Env {
    Env {
        flags: to_ref(flags),
        trap_bit: kani::any(),
        regs: kani::any(),
        reg_type: kani::any(),
        reg_index: kani::any(),
        len: kani::any(),
        values: [kani::any(), kani::any()],
        is_register: [true, kani::any()],
        addr_mode: [kani::any(), kani::any()],
        stored: [None, None],
        jump: None,
    }
}

type Method = fn(&mut Env) -> Result<i32, Exc>;

/// Same stored values, same flags, same error - for all operands, flags and widths (also invalid ones).
fn check_alu(op: AluOp, method: Method) {
    check_alu_width(op, method, kani::any());
}

fn check_alu_width(op: AluOp, method: Method, width: u32) {
    let flags = any_flags();
    let mut e = env(flags);
    e.len = width;
    let (v0, v1, len) = (e.values[0], e.values[1], e.len);
    if op == AluOp::Not {
        // `not` reads the operand without a width, so the value is one the operand can hold
        kani::assume(k::value_mask(len).map_or(true, |m| v0 & !m == 0));
    }
    let expected = method(&mut e);
    match k::alu(op, flags, v0, v1, len) {
        Ok(out) => {
            assert!(expected == Ok(0));
            assert!(e.stored[0] == out.first);
            assert!(e.stored[1] == if e.is_register[1] { out.second } else { None });
            assert!(e.flags == to_ref(out.flags));
        }
        Err(AluError::BadLength) => assert!(expected == Err(Exc::Argument)),
        Err(AluError::Division) => assert!(expected == Err(Exc::Raised(BIP_0007))),
    }
    kani::cover!(expected.is_ok(), "completes");
}

macro_rules! alu {
    ($($name:ident $op:ident $method:ident;)*) => { $(
        #[kani::proof]
        fn $name() {
            check_alu(AluOp::$op, il::$method);
        }
    )* };
}

alu! {
    comp Comp op_comp;
    subb Subb op_subb;
    subc Subc op_subc;
    adds Adds op_adds;
    addc Addc op_addc;
    and And op_and;
    or Or op_or;
    xor Xor op_xor;
    not Not op_not;
    test Test op_test;
    asr Asr op_asr;
    lsl Lsl op_lsl;
    lsr Lsr op_lsr;
    asl Asl op_asl;
}

// `mult` is split by operand width, together the four cases cover every width.
#[kani::proof]
#[kani::solver(z3)]
fn mult_8() {
    check_alu_width(AluOp::Mult, il::op_mult, 1);
}

#[kani::proof]
#[kani::solver(z3)]
fn mult_16() {
    check_alu_width(AluOp::Mult, il::op_mult, 2);
}

#[kani::proof]
#[kani::solver(z3)]
fn mult_32() {
    check_alu_width(AluOp::Mult, il::op_mult, 4);
}

#[kani::proof]
#[kani::solver(z3)]
fn mult_invalid_width() {
    let width = kani::any();
    kani::assume(!matches!(width, 1 | 2 | 4));
    let mut e = env(any_flags());
    e.len = width;
    let (v0, v1) = (e.values[0], e.values[1]);
    assert!(il::op_mult(&mut e) == Err(Exc::Argument));
    assert!(k::alu(AluOp::Mult, any_flags(), v0, v1, width) == Err(AluError::BadLength));
}

#[kani::proof]
#[kani::solver(z3)]
fn divs() {
    check_alu(AluOp::Divs, il::op_divs);
}

fn check_jump(cond: Cond, method: Method) {
    let flags = any_flags();
    let mut e = env(flags);
    let taken = k::branch(cond, flags);
    assert!(method(&mut e) == Ok(0));
    assert!(e.jump == if taken { Some(e.values[0]) } else { None });
    assert!(e.flags == to_ref(flags));
    kani::cover!(taken, "taken");
    kani::cover!(!taken, "not taken");
}

#[kani::proof]
fn conditional_jumps() {
    let table: [(Cond, Method); 14] = [
        (Cond::C, il::op_jc),
        (Cond::Ae, il::op_jae),
        (Cond::Z, il::op_jz),
        (Cond::Nz, il::op_jnz),
        (Cond::V, il::op_jv),
        (Cond::Nv, il::op_jnv),
        (Cond::Mi, il::op_jmi),
        (Cond::Pl, il::op_jpl),
        (Cond::G, il::op_jg),
        (Cond::Ge, il::op_jge),
        (Cond::L, il::op_jl),
        (Cond::Le, il::op_jle),
        (Cond::A, il::op_ja),
        (Cond::Be, il::op_jbe),
    ];
    for (cond, method) in table {
        check_jump(cond, method);
    }
}

/// `jt` and `jnt`
#[kani::proof]
fn trap_jumps() {
    let mut e = env(any_flags());
    let is_jnt: bool = kani::any();
    let test = if e.addr_mode[1] == 0 {
        None
    } else {
        Some(e.values[1])
    };
    let taken = k::trap_detected(e.trap_bit, test, is_jnt) != is_jnt;
    assert!(
        if is_jnt {
            il::op_jnt(&mut e)
        } else {
            il::op_jt(&mut e)
        } == Ok(0)
    );
    assert!(e.jump == if taken { Some(e.values[0]) } else { None });
}

/// `Flags.ToValue`, `Flags.FromValue` (`pushf`, `popf`)
#[kani::proof]
fn flags_word() {
    let flags = any_flags();
    let mut e = env(flags);
    assert!(il::flags_to_value(&mut e) == Ok(flags.to_value() as i32));
    let v: u32 = kani::any();
    assert!(il::flags_from_value(&mut e, v as i32) == Ok(0));
    assert!(e.flags == to_ref(Flags::from_value(v)));
}

/// `Flags.UpdateFlags` alone (`move` and others use it without the arithmetic unit)
#[kani::proof]
fn update_flags() {
    let flags = any_flags();
    let mut e = env(flags);
    let mut f = flags;
    let (v, len): (u32, u32) = (kani::any(), kani::any());
    let ok = f.update(v, len).is_ok();
    assert!(il::flags_update_flags(&mut e, v as i32, len as i32).is_ok() == ok);
    assert!(e.flags == to_ref(f));
}

/// Every integer register on every content of the shared register file
#[kani::proof]
#[kani::unwind(5)]
fn registers() {
    let mut e = env(any_flags());
    let index: u8 = kani::any();
    let (reg, count, kind) = match kani::any::<u8>() % 3 {
        0 => (IntReg::Ab(index), 32, il::REG_AB),
        1 => (IntReg::I(index), 16, il::REG_I),
        _ => (IntReg::L(index), 8, il::REG_L),
    };
    kani::assume(index < count);
    e.reg_type = kind;
    e.reg_index = index as u32;
    assert!(il::register_get_data_len(&mut e) == Ok(reg.width() as i32));
    assert!(il::register_get_value_data(&mut e) == Ok(reg.read(&e.regs) as i32));
    let mut file = e.regs;
    let v: u32 = kani::any();
    reg.write(&mut file, v);
    assert!(il::register_set_value_data(&mut e, v as i32) == Ok(0));
    let at: usize = kani::any();
    kani::assume(at < 32);
    assert!(e.regs[at] == file[at]);
}
