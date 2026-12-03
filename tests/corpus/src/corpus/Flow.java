package corpus;
import java.lang.invoke.*;
import java.util.*;

public class Flow {
    public int packed(int a) {
        switch (a) {
            case 0: return 100; case 1: return 201; case 2: return 302; case 3: return 403;
            case 4: return 504; case 5: return 605; case 6: a = a * 7; break; case 7: a = a - 9;
            case 8: a = a ^ 3; break; default: a = -a;
        }
        return a + 1;
    }
    public String sparse(int a) {
        switch (a) {
            case -5: return "m5"; case 100: return "h"; case 2000: return "2k"; case 30000: return "30k";
            case 400000: return "400k"; case 5000000: return "5m"; default: return "d";
        }
    }
    public String strsw(String s) {
        switch (s) {
            case "alpha": return "1"; case "beta": return "2"; case "gamma": return "3";
            case "delta": return "4"; case "eps": return "5"; default: return "0";
        }
    }
    public Object poly(MethodHandle mh, String s) throws Throwable {
        int r = (int) mh.invokeExact(s, 3);
        return mh.invoke(r, "x");
    }
    public static int fin(int a) {
        try { if (a > 3) return a; a = Integer.parseInt("1" + a); }
        catch (NumberFormatException e) { a = -1; }
        finally { a += 100; System.out.println(a); }
        return a;
    }
    public int whileTry(Iterator<String> it) {
        int n = 0;
        while (it.hasNext()) {
            try { n += Integer.parseInt(it.next()); } catch (RuntimeException e) { n--; continue; }
            if (n > 50) break;
        }
        return n;
    }
    interface Def { default int twice(int x) { return x * 2; } static int one() { return 1; } int abs(int v); }
    // An interface whose fields are computed: the bytecode has a static
    // initialiser, Java source cannot. One value after another goes to the
    // declarations; with a branch in it the block needs a class to be in.
    interface Plain { int BIG = Integer.parseInt("42"); String TAG = "t" + BIG; }
    interface Branchy { String MODE = System.getProperty("corpus.none") == null ? "none" : "set"; int LEN = MODE.length() + Plain.BIG; }
    public int elsewhere(int n) { return new Control.Tag(n + 1).n; }
    public String computed() { return Plain.BIG + Plain.TAG + Branchy.MODE + Branchy.LEN; }
    // the object is made in one block, constructed in another (a branch
    // among the arguments) and used after that
    public String lateNew(boolean flag, int n) {
        StringBuilder sb = new StringBuilder(flag ? "yes" : "no");
        sb.append(n);
        return sb.toString();
    }
    static class Five { final int a, b; Five(int a, int b, int c, int d, int e) { this.a = a + c + e; this.b = b + d; } }
    // super(...) with more arguments than a plain call takes: the range
    // form, on `this` itself or (the arguments in another order) on a copy
    // of it in a register next to them
    static class Wider extends Five {
        final int sum;
        Wider(int a, int b, int c, int d, int e) { super(a, b, c, d, e); sum = a; }
        Wider(int a, int b, int c, int d, int e, int f) { super(e, d, c, b, a); sum = f; }
    }
    // (test_corpus.ConstructionTests changes the bytes of these two so that
    // the object is made by the constructor of Five, as R8 leaves it)
    static class Plainer extends Five { Plainer(int a) { super(a, a, a, a, a); } }
    static Five plainer(int n) { return new Five(n, 2, 3, 4, 5); }
    static Five wider(int n) { return new Wider(n, 2, 3, 4, 5); }
    // what Java wants written and Dalvik does not (consttype.py): which
    // method `null` is for, an int literal for a byte, and (once
    // test_corpus.LooseTypeTests has taken the check-cast away, as R8 does)
    // the class an Object is used as
    static final class Lone { int n; }
    interface Mark { }
    static String pick(String s) { return "s"; }
    static String pick(Integer i) { return "i"; }
    static String only(String s) { return s; }
    static int narrow(byte b, short s) { return b + s; }
    static String nulls() { return pick((String) null) + only(null) + narrow((byte) 6, (short) 7); }
    static String kind(Object o) { return "o"; }
    static String kind(String s) { return "s"; }
    static String kinds(String s) { return kind((Object) s) + kind(s); }
    static int held(Object o) { return ((List<?>) o).size(); }
    static boolean marked(Lone l) { return (Object) l instanceof Mark; }
    // a class with no code for a method it inherits as abstract: R8 leaves
    // those (test_corpus.UnimplementedTests takes `abstract` off Half)
    // (a constant that is 0 has no value in the DEX)
    interface Seek { int CUR = 1; int END = 2; int SET = 0; String NONE = null; }
    static int seek(int how) { return how == Seek.SET ? Seek.CUR : Seek.END; }
    interface Sided { String side(); }
    abstract static class Shape { abstract int area(); abstract int sides(); int both() { return area() + sides(); } }
    abstract static class Half extends Shape implements Sided { int area() { return 1; } }
    // (and of the platform: UnimplementedTests takes `abstract` off this one too)
    abstract static class Late implements Runnable, java.util.Comparator<String> { }
    static boolean anyTrue(boolean[] a) { boolean c = false; for (boolean b : a) c |= b; return c; }
    static int counted(boolean a, boolean b, int[] at) { int n = 0; if (a) n++; at[n] = b ? 1 : 0; return n + at[n]; }
    // (the handler is the head of the loop: there is no code for the catch block)
    static int again(java.util.concurrent.BlockingQueue<Integer> q, StringBuilder log) {
        while (true) { try { log.append('t'); return q.take(); } catch (InterruptedException e) { } }
    }
    // (b is assigned once whichever way, which Java sees and the decompiler does not look for;
    //  NONE has no value in the DEX and no assignment in the initialiser LOCK makes necessary)
    static class Fin { static final int NONE = 0; static final Object LOCK = new Object();
        final int a; final int b; Fin(boolean c) { a = 1; if (c) { b = 2; seen(this); } else b = 3; }
        static void seen(Fin f) { } }
    // (a field called like one of the class above: R8 leaves such where it puts classes together)
    static class Base { int tag = 1; }
    static class Hides extends Base { String tag = "h";
        Hides(int n) { super.tag = n; }
        int both() { return ((Base) this).tag + tag.length(); }
        static int of(Hides h) { ((Base) h).tag++; return ((Base) h).tag; } }
    // (the bridge `Object make(String)` is in Makes, the method it calls in the class above)
    interface Maker<T> { T make(String s); }
    static class Made { public StringBuilder make(String s) { return new StringBuilder(s); } }
    static class Makes extends Made implements Maker<StringBuilder> { }
    static String made(String s) { Maker<StringBuilder> m = new Makes(); return m.make(s).append('!').toString(); }
    // (one 0 for the counter and for the null: D8 copies it from one register to the other)
    public static String nil(int n, String[] from) { int i = 0; String s = null; String t = null;
        while (i < n) { if (s == null) s = from[i]; else t = s + from[i]; i++; } return s + "/" + t + "/" + i; }
    record Rec(int a, String b) { }
    enum Op { ADD("+") { int ap(int a, int b) { return a + b; } }, SUB("-") { int ap(int a, int b) { return a - b; } };
        final String sym; Op(String s) { sym = s; } abstract int ap(int a, int b); }
    static class Wide { Wide(int a, int b, int c, int d, int e, int f) { } }
    public Object manyArgs(List<Object> sink, int a) {
        // six arguments force invoke-direct/range and a copy of the new reference
        Wide w = new Wide(a, a + 1, a + 2, a + 3, a + 4, a + 5);
        sink.add(w);
        sink.add(w);
        return w;
    }
    public String members(int x, int y) {
        Rec r = new Rec(x, "r" + y);
        Rec q = new Rec(x, "r" + y);
        Def d = v -> v < 0 ? -v : v;
        return Op.ADD.ap(x, y) + "," + Op.valueOf("SUB").ap(x, y) + Op.SUB.sym + Op.values().length
            + r + r.equals(q) + (r.hashCode() == q.hashCode()) + r.equals(new Rec(y, "z")) + r.a() + r.b()
            + d.twice(d.abs(y - x)) + Def.one() + Op.ADD.name() + Op.SUB.ordinal();
    }
    public int cmpValue(long a, long b) { return Long.compare(a, b) + 1; }
    public boolean bools(boolean a, boolean b) { boolean c = a ^ b; c &= !a; return c | b; }
    public char chars(String s) { char c = s.charAt(0); if (c >= 'a' && c <= 'z') c = (char) (c - 32); return c; }
    public long longs(long a) { if (a > 0x100000000L) return a & 0xFFFFFFFFL; return a == -1L ? Long.MIN_VALUE : 5L; }
    public float fl(float a) { return a * 0.5f + 1.0f / a - (float) Math.PI; }
    public int instance(Object o) { if (o instanceof int[] arr) return arr.length; if (o instanceof List<?> l) return l.size(); return -1; }
    static class Res implements AutoCloseable {
        final StringBuilder log; final String name;
        Res(StringBuilder log, String name) { this.log = log; this.name = name; log.append('<').append(name); }
        int use(int v) { if (v < 0) throw new IllegalStateException(name); log.append(v); return v * 2; }
        public void close() { log.append(name).append('>'); }
    }
    public int resources(StringBuilder log, int v) {
        try (Res a = new Res(log, "a"); Res b = new Res(log, "b")) {
            if (v == 7) return -7;
            return a.use(v) + b.use(v + 1);
        } catch (IllegalStateException e) {
            log.append('!').append(e.getMessage());
            return -1;
        } finally { log.append(';'); }
    }
    public int finLoop(StringBuilder log, int n) {
        int total = 0;
        for (int i = 0; i < n; i++) {
            try {
                if (i == 3) continue;
                if (i == 5) break;
                total += 10 / (i - 1);
            } catch (ArithmeticException e) { log.append('z'); total--; }
            finally { log.append(i); }
        }
        return total;
    }
    public int finReturn(StringBuilder log, int[] a, int i) {
        try {
            if (i < 0) return -1;
            log.append(a[i]);
        } finally { log.append('f'); }
        return a.length;
    }
    public String strsw2(String s, int n) {
        String r = "";
        for (int i = 0; i < n; i++) {
            switch (s) {
                case "Aa": case "BB": r += "c"; break;   // the two have one hash code
                case "one": r += 1;                         // falls through
                case "two": r += 2; break;
                case "stop": return r + "!";
                default: r += "?";
            }
        }
        return r;
    }
    enum Dir { N, E, S, W, UP, DOWN }
    static class Maps {
        // what javac and Kotlin generate for a switch over an enum of another module
        static final int[] MAP = new int[Dir.values().length];
        static {
            try { MAP[Dir.S.ordinal()] = 1; } catch (NoSuchFieldError e) { }
            try { MAP[Dir.UP.ordinal()] = 2; } catch (NoSuchFieldError e) { }
            try { MAP[Dir.N.ordinal()] = 3; } catch (NoSuchFieldError e) { }
        }
    }
    String dir(Dir d) {
        switch (d) { case N: return "n"; case E: return "e"; case S: return "s"; case W: return "w"; case UP: return "u"; default: return "?"; }
    }
    int mapped(Dir d) {
        switch (Maps.MAP[d.ordinal()]) { case 1: return 10; case 2: return 20; case 3: return 30; default: return 0; }
    }
    public String dirs() {
        StringBuilder b = new StringBuilder();
        for (Dir d : Dir.values()) b.append(dir(d)).append(mapped(d)).append(d == Dir.W ? "!" : "");
        return b.toString();
    }
    static void closeFinally(AutoCloseable c, Throwable cause) throws Exception {
        if (cause == null) c.close(); else try { c.close(); } catch (Throwable t) { cause.addSuppressed(t); }
    }
    public int useLike(StringBuilder log, int v) throws Exception {
        // the shape of Kotlin's inlined `r.use { }`
        Res r = new Res(log, "k");
        int out;
        try { out = r.use(v); }
        catch (Throwable e) { try { throw e; } finally { closeFinally(r, e); } }
        closeFinally(r, null);
        return out;
    }
    public static int closeQuietly(int kind) {
        try {
            if (kind == 1) throw new AssertionError("a");
            if (kind == 2) throw new IllegalStateException("bio == null");
            if (kind == 3) throw new IllegalStateException("other");
            if (kind == 4) throw new Exception("e");
            return 0;
        } catch (AssertionError e) {
            throw e;
        } catch (RuntimeException e) {
            if (!"bio == null".equals(e.getMessage())) throw e;
            return 1;
        } catch (Exception ignored) {
            return 2;
        }
    }
    @SuppressWarnings("unchecked")
    static <E extends Throwable> void sneakyThrow(Throwable t) throws E {
        throw (E) t;
    }
    static int sneakyIo(int v) {
        if (v == -1) sneakyThrow(new java.io.IOException("sneaky-io"));
        if (v == -2) throw new IllegalArgumentException("plain-iae");
        return v + 10;
    }
    static <E extends Throwable> int callAs(int v) throws E {
        return sneakyIo(v);
    }
    public static String catchSneaky(int v) {
        try {
            return "ok:" + Flow.<java.io.IOException>callAs(v);
        } catch (java.io.IOException e) {
            return "caught:" + e.getMessage();
        }
    }
    public static int catchCondCall(int[] state, int v, int target) {
        try {
            if (v != 0) {
                state[0] = 1;
                if (sneakyIo(v) == target) {
                    return 100;
                }
            } else {
                state[0] = sneakyIo(0);
            }
        } catch (RuntimeException e) {
            return state[0] + 50;
        }
        return state[0];
    }
    @SuppressWarnings("unchecked")
    public static <E extends Throwable> int rethrowSwapped(int v) throws E {
        try {
            return sneakyIo(v);
        } catch (Throwable e) {
            if (v == -1) {
                e = new IllegalStateException("swapped");
            }
            throw (E) e;
        }
    }
    public static double doubleSeed(int mode, double x) {
        double best = 60.0;
        if (mode == 1) {
            if (x > 50.0) {
                best = 49.0;
            }
        } else {
            best = x;
        }
        return Math.max(best, 10.0);
    }
    public static float floatLoop(int n, float seed) {
        float cur = (n > 0) ? seed : 0.0f;
        for (int i = 0; i < n; i++) {
            float copy = cur;
            if (i == 2) {
                copy = copy + 1.5f;
            }
            cur = copy;
        }
        return cur;
    }
    public static String charOrEof(String s, int idx) {
        int eof = -1;
        int ch = (idx < s.length()) ? s.charAt(idx) : eof;
        if (ch == eof || ch == '/') {
            return "end:" + ch;
        }
        StringBuilder sb = new StringBuilder();
        sb.append((char) ch);
        return sb.toString();
    }
    public static int negShort(short s, byte[] arr) {
        int ns = -s;
        int nb = arr[0];
        if (s != 0) {
            nb = ~nb;
        }
        return (s == 1) ? (short) ns : (ns + nb);
    }
    public static int narrowStores(boolean flag, int seed) {
        byte[] out = new byte[2];
        out[0] = (byte) (flag ? 1 : 0);
        int v = flag ? seed : 16;
        out[1] = (byte) v;
        return out[0] * 100 + out[1];
    }
    public static long boolToWide(boolean flag, long base) {
        return (base - (long) (flag ? 1 : 0)) + (long) ((double) (flag ? 1 : 0) * 2.0);
    }
    public static int catchOrBytes(int x) {
        Object res;
        try {
            res = new byte[x];
        } catch (NegativeArraySizeException e) {
            res = e;
        }
        return ((res instanceof byte[]) ? ((byte[]) res).length : -1) + x;
    }
    public static String charAsIntOverload(String s) {
        StringBuilder sb = new StringBuilder();
        char c = s.charAt(0);
        sb.append((int) c).append(':').append(c);
        return sb.toString();
    }
    public static int pickDual(CharSequence c) { return c.length() + 10; }
    public static int pickDual(Comparable<?> c) { return c.toString().length() + 20; }
    public static int dualOverload(String s) {
        return pickDual((CharSequence) s) * 100 + pickDual((Comparable<?>) s);
    }
    @SuppressWarnings("unchecked")
    public static <N extends Number> N boundedPick(Number n) {
        return n == null ? null : (N) n;
    }
    public static String guardedCast(Object x) {
        CharSequence cs;
        try {
            cs = (CharSequence) x;
        } catch (ClassCastException e) {
            throw new IllegalStateException("bad:" + x, e);
        }
        return cs == null ? "null" : ("ok:" + cs.length());
    }
    class TaggedInner {
        final int v;
        TaggedInner(@Basics.Rt(s = "innerParam") int v) {
            this.v = v + packed(0);
        }
    }
    public int taggedCheck(int v) {
        return new TaggedInner(v).v;
    }
    public static String paramAnnotated(
        @Basics.Rt(s = "first", l = 9L) @Deprecated String a,
        int plain,
        @Basics.Rt(s = "last") List<String> tail,
        @Basics.Rt(s = "va") int... more
    ) {
        return a + ":" + plain + ":" + tail.size() + ":" + more.length;
    }
}
