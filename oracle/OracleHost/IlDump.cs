// Dumps the compiled IL of methods of EdiabasNet as text (input of proofs/il2rust.py).
using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using EdiabasLib;

static class IlDump
{
    const BindingFlags All = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly;

    static readonly OpCode[] OneByte = new OpCode[256], TwoByte = new OpCode[256];

    static string Name(MemberInfo m)
    {
        string s = (m.DeclaringType == null ? "" : m.DeclaringType.Name + ".") + m.Name;
        return m is MethodBase b ? s + "(" + string.Join(",", b.GetParameters().Select(p => p.ParameterType.Name)) + ")" : s;
    }

    static void Dump(MethodBase m, TextWriter o)
    {
        MethodBody body = m.GetMethodBody();
        byte[] il = body.GetILAsByteArray();
        o.WriteLine($"method {Name(m)} static={m.IsStatic}");
        o.WriteLine("locals " + string.Join(" ", body.LocalVariables.Select(l => l.LocalType.Name)));
        foreach (ExceptionHandlingClause c in body.ExceptionHandlingClauses)
            o.WriteLine($"{c.Flags.ToString().ToLowerInvariant()} {c.TryOffset} {c.TryLength} {c.HandlerOffset} {c.HandlerLength} {(c.Flags == ExceptionHandlingClauseOptions.Clause ? c.CatchType.Name : "")}");
        for (int p = 0; p < il.Length;)
        {
            int at = p;
            OpCode op = il[p] == 0xFE ? TwoByte[il[++p]] : OneByte[il[p]];
            p++;
            string arg = "";
            switch (op.OperandType)
            {
                case OperandType.InlineNone: break;
                case OperandType.ShortInlineBrTarget: arg = (p + 1 + (sbyte)il[p]).ToString(); p++; break;
                case OperandType.InlineBrTarget: arg = (p + 4 + BitConverter.ToInt32(il, p)).ToString(); p += 4; break;
                case OperandType.ShortInlineI: arg = ((sbyte)il[p]).ToString(); p++; break;
                case OperandType.ShortInlineVar: arg = il[p].ToString(); p++; break;
                case OperandType.InlineI: arg = BitConverter.ToInt32(il, p).ToString(); p += 4; break;
                case OperandType.InlineI8: arg = BitConverter.ToInt64(il, p).ToString(); p += 8; break;
                case OperandType.InlineR: arg = "0x" + BitConverter.ToInt64(il, p).ToString("X16"); p += 8; break;
                case OperandType.InlineString: arg = "\"\""; p += 4; break;
                case OperandType.InlineSwitch:
                    int n = BitConverter.ToInt32(il, p);
                    int end = p + 4 + 4 * n;
                    arg = string.Join(" ", Enumerable.Range(0, n).Select(i => end + BitConverter.ToInt32(il, p + 4 + 4 * i)));
                    p = end;
                    break;
                case OperandType.InlineMethod:
                case OperandType.InlineField:
                case OperandType.InlineType:
                case OperandType.InlineTok:
                    arg = Name(m.Module.ResolveMember(BitConverter.ToInt32(il, p), null, null));
                    p += 4;
                    break;
                default: throw new NotSupportedException(op.Name);
            }
            o.WriteLine($"{at} {op.Name} {arg}".TrimEnd());
        }
        o.WriteLine("end");
    }

    // names: Class.Method, "Class." for a nested class
    public static void Run(string[] names, TextWriter o)
    {
        foreach (FieldInfo f in typeof(OpCodes).GetFields())
            if (f.GetValue(null) is OpCode c)
                (c.Size == 1 ? OneByte : TwoByte)[c.Value & 0xFF] = c;
        Type rt = typeof(EdiabasNet).GetNestedType("RegisterType", BindingFlags.NonPublic | BindingFlags.Public);
        o.WriteLine("enum RegisterType " + string.Join(" ", Enum.GetValues(rt).Cast<object>().Select(v => v + "=" + Convert.ToInt32(v))));
        foreach (string name in names)
        {
            string[] p = name.Split('.');
            Type t = p.Length == 1 ? typeof(EdiabasNet) : typeof(EdiabasNet).GetNestedType(p[0], BindingFlags.NonPublic | BindingFlags.Public);
            foreach (MethodInfo m in t.GetMethods(All).Where(m => m.Name == p[^1])) Dump(m, o);
        }
    }
}
