// Differential-testing host around the ORIGINAL C# EdiabasLib.  No upstream code is modified.
// Modes:  tables | num | run   (see ../../crates/ediabas/src/bin/ediabas-host.rs for the Rust twin)
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using EdiabasLib;

static class Program
{
    static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    static StreamWriter Out;

    static int Main(string[] args)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        CultureInfo.CurrentCulture = Inv;
        Out = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false), 1 << 16) { NewLine = "\n" };
        switch (args.Length > 0 ? args[0] : "")
        {
            case "tables": Tables(); break;
            case "num": Num(); break;
            case "run": Run(); break;
            case "sim": Sim(); break;
            case "il": IlDump.Run(args[1..], Out); break;
            case "weeks":
                for (int y = 1990; y <= 2100; y++)
                {
                    Out.Write(y + " ");
                    for (DateTime d = new DateTime(y, 1, 1); d.Year == y; d = d.AddDays(1))
                    {
                        Out.Write((char)('0' + CultureInfo.InvariantCulture.Calendar.GetWeekOfYear(d, CalendarWeekRule.FirstFourDayWeek, DayOfWeek.Monday)));
                    }
                    Out.Write('\n');
                }
                break;
            default: return 2;
        }
        Out.Flush();
        return 0;
    }

    static void Tables()
    {
        Encoding enc = Encoding.GetEncoding(1252);
        for (int i = 0; i < 256; i++) Out.WriteLine($"D {i} {(int)enc.GetString(new[] { (byte)i })[0]}");
        for (int i = 0; i < 65536; i++)
        {
            if (i >= 0xD800 && i < 0xE000) continue;
            char c = (char)i; string s = c.ToString();
            byte[] b = enc.GetBytes(s);
            if (b.Length != 1) Out.WriteLine($"X {i} {b.Length}");
            else if (b[0] != (byte)'?' || i == '?') Out.WriteLine($"E {i} {b[0]}");
            string u = s.ToUpper(Inv), l = s.ToLower(Inv);
            if (u != s) Out.WriteLine($"U {i} {(int)u[0]} {u.Length}");
            if (l != s) Out.WriteLine($"L {i} {(int)l[0]} {l.Length}");
            if (char.IsLetter(c)) Out.WriteLine($"T {i}");
            if (char.IsWhiteSpace(c)) Out.WriteLine($"W {i}");
        }
        for (uint i = 0; i < 420; i++) Out.WriteLine($"N {i} {(EdiabasNet.ErrorCodes)i} {EdiabasNet.GetErrorDescription((EdiabasNet.ErrorCodes)i)}");
    }

    static string D(double d) => BitConverter.DoubleToInt64Bits(d).ToString("X16", Inv);
    static double P(string s) => BitConverter.Int64BitsToDouble(long.Parse(s, NumberStyles.HexNumber, Inv));
    static string Esc(string s)
    {
        if (s == null) return "<null>";
        StringBuilder sb = new StringBuilder("\"");
        foreach (char c in s)
        {
            if (c >= 32 && c < 127 && c != '\\' && c != '"') sb.Append(c);
            else sb.Append("\\u").Append(((int)c).ToString("X4", Inv));
        }
        return sb.Append('"').ToString();
    }
    static string Unesc(string s)
    {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == '\\' && i + 5 < s.Length + 0 && s[i + 1] == 'u') { sb.Append((char)Convert.ToInt32(s.Substring(i + 2, 4), 16)); i += 5; }
            else sb.Append(s[i]);
        }
        return sb.ToString();
    }

    // stdin: "file <path>" | "req <hex> <ecu> <wake>" | "key <ecu> <wake>" (tab separated, "-" is null)
    static void Sim()
    {
        EdSimFile f = null;
        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            string[] w = line.Split('\t');
            int? A(int i) => w[i] == "-" ? null : int.Parse(w[i], Inv);
            string r;
            try
            {
                if (w[0] == "file")
                {
                    f = new EdSimFile(w[1]);
                    r = $"{f.FileValid} {f.UBatVolt} {f.UBatCurrent} {f.UBatHistory} {f.IgnitionVolt} {f.IgnitionCurrent} {f.IgnitionHistory}";
                }
                else
                {
                    List<byte> d = w[0] == "req" ? f.GetResponse(new List<byte>(Convert.FromHexString(w[1])), A(2), A(3)) : f.GetKeyBytes(A(1), A(2));
                    r = d == null ? "null" : Convert.ToHexString(d.ToArray());
                }
            }
            catch (Exception e) { r = "EX " + e.Message; }
            Out.Write(r + "\n");
        }
    }

    static void Num()
    {
        MethodInfo rsd = typeof(EdiabasNet).GetMethod("RoundToSignificantDigits", BindingFlags.NonPublic | BindingFlags.Static);
        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            string[] w = line.Split('\t');
            string r;
            switch (w[0])
            {
                case "fmt": r = string.Format(Inv, "{0}", P(w[1])); break;
                case "cust": r = string.Format(Inv, "{0:" + w[2] + "}", P(w[1])); break;
                case "parse": { double v = EdiabasNet.StringToFloat(Unesc(w[1]), out bool ok); r = D(v) + " " + ok; break; }
                case "val": { long v = EdiabasNet.StringToValue(Unesc(w[1]), out bool ok); r = v.ToString(Inv) + " " + ok; break; }
                case "hex": r = BitConverter.ToString(EdiabasNet.HexToByteArray(Unesc(w[1]))); break;
                case "round":
                    try { r = D((double)rsd.Invoke(null, new object[] { P(w[1]), uint.Parse(w[2], Inv) })); }
                    catch (TargetInvocationException e) { r = "EX " + e.InnerException.Message; }
                    break;
                case "cast":
                    { double d = P(w[1]); r = $"{(sbyte)d} {(byte)d} {(short)d} {(ushort)d} {(int)d} {(uint)d} {(long)d} {(ulong)d}"; break; }
                case "res":
                    {   // res <type> <payload> <format>
                        object o = w[1] == "i" ? long.Parse(w[2], Inv) : w[1] == "d" ? P(w[2]) : w[1] == "s" ? Unesc(w[2]) : (object)new byte[0];
                        r = Esc(EdiabasNet.FormatResult(new EdiabasNet.ResultData(EdiabasNet.ResultType.TypeL, "X", o), Unesc(w[3]))); break;
                    }
                case "iniint": { int.TryParse(Unesc(w[1]), NumberStyles.Any, Inv, out int v); r = v.ToString(Inv); break; }
                case "enc": EdiabasNet.EncodeFileNameKey = Unesc(w[2]); r = EdiabasNet.EncodeFileName(Unesc(w[1])) + " " + Esc(EdiabasNet.DecodeFileName(EdiabasNet.EncodeFileName(Unesc(w[1])))); break;
                default: r = "?"; break;
            }
            Out.WriteLine(r);
        }
    }

    // input line: name \t cfg \t ifh \t maxsteps \t noInitForVJobs \t sgbd \t job...   (all \uXXXX-escaped)
    static void Run()
    {
        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            string[] w = line.Split('\t');
            for (int i = 0; i < w.Length; i++) w[i] = Unesc(w[i]);
            Out.WriteLine("CASE " + w[0]);
            try { RunCase(w); }
            catch (Exception ex) { Out.WriteLine("CASE-EX " + Esc(EdiabasNet.GetExceptionText(ex, false, false))); }
            Out.WriteLine("END");
            Out.Flush();
        }
    }

    static void RunCase(string[] w)
    {
        long steps = 0, maxSteps = long.Parse(w[3], Inv);
        using (EdiabasNet ed = new EdiabasNet(w[1]))
        {
            string ifh = w[2];
            EdInterfaceBase ei = null;
            if (EdInterfaceObd.IsValidInterfaceNameStatic(ifh)) ei = new EdInterfaceObd();
            else if (EdInterfaceEdic.IsValidInterfaceNameStatic(ifh)) ei = new EdInterfaceEdic();
            else if (EdInterfaceAds.IsValidInterfaceNameStatic(ifh)) ei = new EdInterfaceAds();
            else if (EdInterfaceEnet.IsValidInterfaceNameStatic(ifh)) ei = new EdInterfaceEnet();
            else if (EdInterfaceRplus.IsValidInterfaceNameStatic(ifh)) ei = new EdInterfaceRplus();
            if (ei is EdInterfaceObd obd && Environment.GetEnvironmentVariable("KLINE_PLAIN") == "1")
            {   // K-line adapter without own intelligence
                obd.InterfaceHasAutoBaudRateFunc = () => false;
                obd.InterfaceHasAutoKwp1281Func = () => false;
            }
            if (ei != null) { ei.IfhName = ifh; ed.EdInterfaceClass = ei; }
            ed.NoInitForVJobs = w[4] == "1";
            ed.ErrorRaisedFunc = e => Out.WriteLine("EVT error " + (uint)e);
            ed.ProgressJobFunc = e => Out.WriteLine($"EVT progress {e.InfoProgressPercent} {Esc(e.InfoProgressText)}");
            ed.AbortJobFunc = () => ++steps > maxSteps;
            ed.SetConfigProperty("EcuPath", Path.GetDirectoryName(w[5]));
            for (int i = 6; i < w.Length; i++)
            {
                if (w[i].StartsWith('!')) { System.Threading.Thread.Sleep(int.Parse(w[i].Substring(1), Inv)); continue; }
                steps = 0;
                string[] p = w[i].Split('#');
                Out.WriteLine("JOB " + Esc(w[i]));
                ed.ArgBinary = null; ed.ArgBinaryStd = null; ed.ResultsRequests = string.Empty;
                if (p.Length >= 2) { if (p[1].StartsWith('|')) ed.ArgBinary = EdiabasNet.HexToByteArray(p[1].Substring(1)); else ed.ArgString = p[1]; }
                if (p.Length >= 3) ed.ResultsRequests = p[2];
                if (p.Length >= 4) { if (p[3].StartsWith('|')) ed.ArgBinaryStd = EdiabasNet.HexToByteArray(p[3].Substring(1)); else ed.ArgStringStd = p[3]; }
                string sgbd = p.Length >= 5 ? p[4] : w[5];
                try { ed.ResolveSgbdFile(Path.GetFileNameWithoutExtension(sgbd)); }
                catch (Exception ex) { Out.WriteLine("RESOLVE-EX " + Esc(EdiabasNet.GetExceptionText(ex, false, false))); }
                try { ed.ExecuteJob(p[0]); }
                catch (Exception ex) { Out.WriteLine("JOB-EX " + (ex is EdiabasNet.EdiabasNetException) + " " + Esc(EdiabasNet.GetExceptionText(ex, false, false))); }
                Out.WriteLine($"LAST {(uint)ed.ErrorCodeLast} {Esc(ed.SgbdFileName)} {Esc(ed.GroupName)} {Esc(ed.FamilyName)}");
                Dump(ed.ResultSets);
            }
        }
    }

    static void Dump(List<Dictionary<string, EdiabasNet.ResultData>> sets)
    {
        if (sets == null) { Out.WriteLine("SETS <null>"); return; }
        Out.WriteLine("SETS " + sets.Count);
        for (int i = 0; i < sets.Count; i++)
            foreach (var kv in sets[i])
            {
                object o = kv.Value.OpData;
                string v = o is long l ? "I" + l.ToString(Inv) : o is double d ? "F" + D(d) : o is string s ? "S" + Esc(s) : o is byte[] b ? "Y" + Convert.ToHexString(b) : "?";
                Out.WriteLine($"R {i} {Esc(kv.Key)} {Esc(kv.Value.Name)} {kv.Value.ResType} {v}");
            }
    }
}
