package corpus;
import java.util.*;
import java.util.function.*;
import java.io.*;

public class Basics<E extends Comparable<E>> implements Runnable {
    public static final int CI = 42;
    public static final long CL = 1234567890123L;
    public static final String CS = "hello\n\"q\" 中文 😀";
    public static final double CD = 3.5;
    public static final float CF = -1.25f;
    public static final boolean CB = true;
    public static final char CC = 'x';
    public static final byte CBY = -3;
    public static final int CNEG = -100000;
    public static final short CSH = -2;
    public static final long CLNEG = -5L;
    public static final float CFNAN = Float.NaN;
    public static final double CDBIG = 1e100;
    public static final double CDINF = Double.NEGATIVE_INFINITY;
    static final int[] ARR = {1, 2, 3, 400000};
    static final String[] SARR = {"a", "b"};
    private List<Map<String, E>> generic;
    @Deprecated public volatile transient int flags;
    enum Color { RED, GREEN, BLUE; int rgb() { return ordinal() * 3; } }
    interface Cb { void call(int x) throws IOException; }
    @interface Ann { String value() default "d"; int[] nums() default {}; }

    class Inner { int v; int outerFlags() { return flags + v; } }
    static class Nested { String s = "n"; }

    @java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)
    @interface Rt {
        String s() default "d"; long l() default 1L; char c() default 'c'; float f() default 1f;
        double d() default 0d; Class<?> k() default Object.class; Color e() default Color.RED;
        int[] arr() default {}; byte b() default 0; short sh() default 0; boolean z() default false;
    }

    public void run() { }

    @Rt(s = "q\"\n", l = -7L, c = 'z', f = 2.5f, d = -0.5, k = String.class, e = Color.BLUE,
        arr = {1, -2}, b = -1, sh = -300, z = true)
    public void annotated() { }

    @Ann(value = "x", nums = {1, 2})
    public int sw(int a) {
        switch (a) {
            case 1: return 10;
            case 2: return 20;
            case 3: a += 5;
            case 4: return a * 2;
            default: return -1;
        }
    }
    public int sparse(int a) {
        switch (a) { case 10: return 1; case 1000: return 2; case 100000: return 3; }
        return 0;
    }
    public String strsw(String s) {
        switch (s) { case "aa": return "A"; case "bb": return "B"; default: return "?"; }
    }
    public int enumsw(Color c) {
        switch (c) { case RED: return 1; case BLUE: return 2; default: return 0; }
    }
    public synchronized void syncm() { flags++; }
    public int syncb(Object o) {
        synchronized (o) { flags += 2; if (flags > 5) return 1; }
        return 0;
    }
    public String tryit(String p) throws IOException {
        try (BufferedReader r = new BufferedReader(new FileReader(p))) {
            return r.readLine();
        } catch (FileNotFoundException | IllegalStateException e) {
            return "nf" + e.getMessage();
        } finally {
            System.out.println("fin");
        }
    }
    public int nestedTry(int[] a, int i) {
        int r = 0;
        try {
            try { r = a[i]; } catch (ArrayIndexOutOfBoundsException e) { r = -1; }
            r = 10 / r;
        } catch (ArithmeticException e) { r = -2; }
        return r;
    }
    public long loops(int n) {
        long s = 0;
        for (int i = 0; i < n; i++) {
            if (i % 3 == 0) continue;
            if (i > 100) break;
            for (int j = i; j > 0; j >>= 1) s += j;
        }
        int k = n;
        do { s ^= k; k--; } while (k > 0);
        outer:
        while (true) {
            for (int q = 0; q < n; q++) { if (s % 7 == q) break outer; s++; }
            if (s > 1000) break;
        }
        return s;
    }
    public Runnable lam(final int x, String s) {
        Function<Integer, String> f = v -> s + v + x;
        Supplier<List<String>> sup = ArrayList::new;
        return () -> System.out.println(f.apply(x) + sup.get());
    }
    public Object anon() {
        return new Comparator<String>() { public int compare(String a, String b) { return a.length() - b.length() + flags; } };
    }
    public boolean cond(int a, int b, Object o) {
        boolean r = (a > 0 && b > 0) || (o == null && a != b);
        String s = o instanceof String ? (String) o : (a > 3 ? "x" : null);
        return r ? s != null : !r;
    }
    public double math(int i, long l, float f, double d, byte b, char c, short sh) {
        long x = (long) i << 33 | l >>> 3;
        int y = (int) (f * d) % 7 - (b & 0xff) + c + sh;
        return x / 3.0 + y + Math.max(i, 5) + (i ^ -1) + (-i) + 0x7fffffffffffffffL + 1e100 + Float.NaN;
    }
    public Object[] arrays(int n) {
        int[][] m = new int[n][3];
        byte[] bs = {1, 2, 3, 4, 5, 6, 7, 8, 9};
        String[] ss = new String[]{"a", "b", "c"};
        char[] cs = {'a', 'b', 'c', 'd', 'e', 'f', 'g'};
        long[] ls = {1L, 2L, 3L, 4L, 5L, 6L};
        m[0][1] = bs.length + cs[2];
        return new Object[]{m, bs, ss, ls, int.class, String[].class, Basics.class};
    }
    public int shifts(int a, int b, long c) {
        a >>>= b;
        c >>>= a;
        return (a >>> 3) + (b >>> a) + (int) (c >>> b) + (a >> 2) + (int) (c >> 5);
    }
    public String concat(int a, String b, long c) { return "a=" + a + ",b=" + b + ",c=" + c; }
    public static <X> X gen(List<? extends X> l, X d) { for (X x : l) if (x != null) return x; return d; }
    public void varargs(String f, Object... args) { String.format(f, args); varargs("x", 1, 2L, 'c', null); }
    public int ternNest(int a) { return a > 0 ? (a > 10 ? 2 : 1) : (a < -10 ? -2 : -1); }
    public void thrower(int a) { if (a < 0) throw new IllegalArgumentException("neg " + a); flags = a; }
    static native int nat(int a);
    public int wide(long a, double b, long c2) { long t = a + c2; double u = b * 2; return (int) (t + u); }
    public boolean cmp(long a, long b, float f, double d) { return a > b || f < 1.5f || d >= 2.5 || a == 0; }
}
