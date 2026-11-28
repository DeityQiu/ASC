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
}
