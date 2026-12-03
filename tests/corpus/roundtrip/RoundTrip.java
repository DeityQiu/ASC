import corpus.Basics;
import corpus.Control;
import corpus.Flow;
import java.io.ByteArrayInputStream;
import java.util.Arrays;

/** Calls the methods of corpus.Control and corpus.Basics and prints the results. */
public class RoundTrip {
    public static void main(String[] args) throws Throwable {
        Control c = new Control();
        StringBuilder o = new StringBuilder();
        c.syncPlain(new Object());
        o.append(c.syncNested(new Object(), new Object())).append(' ');
        o.append(c.syncLoop(Arrays.asList("ab", "", "cde"))).append(' ');
        o.append(c.syncTry("12")).append(c.syncTry("x")).append(' ');
        o.append(c.syncCaught(new Object(), 1)).append(c.syncCaught(new Object(), 7)).append(' ');
        o.append(c.ignored(" x ", 1)).append(c.ignored("", 1)).append(c.ignored(" ", 9)).append(c.ignored(null, 1)).append(' ');
        for (int i : new int[]{0, 1, 2, 5}) o.append(c.twoStatements(new int[]{4, 2, 1, 0}, i)).append(',');
        for (String s : new String[]{"8", "x", ""}) o.append(c.separateCatches(s)).append(',');
        o.append(c.tryFinally(new ByteArrayInputStream(new byte[]{7}))).append(' ');
        o.append(c.tryInLoop(new String[]{"1", "2", "z", "4"})).append(' ');
        o.append(c.tryAroundLoop(new String[]{"1", "2"})).append(c.tryAroundLoop(new String[]{"1", "q"})).append(' ');
        for (int k : new int[]{-1, 3}) for (String s : new String[]{"5", "zz"}) o.append(c.tryIf(s, k)).append(',');
        o.append(c.continues(new int[]{1, -2, 0, 60, 70, 3})).append(' ');
        int[][] m = {{1, 2}, {3, -1, 9}, {4}};
        o.append(c.labelledContinue(m)).append(' ').append(c.labelledBreak(m)).append(' ');
        o.append(c.labelledBreak(new int[][]{{1}, {2}})).append(' ');
        for (boolean r : new boolean[]{true, false}) for (String s : new String[]{null, "s"}) o.append(c.sharedTail(r, s)).append(',');
        o.append(c.retry(5)).append(c.retry(2));
        o.append(' ').append(java.util.Arrays.deepToString(c.jagged(3)));
        for (String[] a : new String[][]{null, {}, {"a"}, {"bb"}, {"ccc"}, {"dddd"}, {"eeeee"}, {"ffffff"}})
            for (int level : new int[]{20, 30, 40}) o.append(c.switchInIf(a, level)).append(',');
        for (int[] codes : new int[][]{{}, {1, 1, 0, 2}, {2, 2, 2}, {1, 7, 1}, {0, 0, 1}, {3, 4, 5, 3}, {5, 5}, {4, 2, 3}})
            o.append(c.breakInSwitch(codes)).append(',');
        o.append(' ');
        for (Object other : new Object[]{null, "x", new int[]{1, 2}, new int[]{1, 2, 3}, new int[]{1, 9, 3}})
            o.append(c.sameItems(new int[]{1, 2, 3}, other) ? 'T' : 'F');
        for (int min : new int[]{1, 3, 9}) o.append(c.firstLong(Arrays.asList("a", "bcd", "efgh"), min)).append(',');
        o.append(c.firstLong(Arrays.<String>asList(), 1)).append(' ');
        for (int[] cache : new int[][]{null, {}, {0, 5}, {4, 0, 6}})
            for (int index : new int[]{0, 1, 2}) o.append(c.cached(cache, index)).append(',');
        for (String a : new String[]{null, "", "a"}) for (String b : new String[]{null, "", "xy", "xyz"})
            for (boolean f : new boolean[]{true, false}) o.append(c.stateful(a, b, f));
        o.append(' ');
        for (String s : new String[]{null, "", "abc"}) o.append(c.guarded(s)).append(',');
        int[][] grid = {{1, 2, 3}, {4, -1, 5}, {}, {6, 7}};
        for (int wanted : new int[]{1, 3, 5, 7, 8}) o.append(c.searchGrid(grid, wanted)).append(',');
        o.append(c.eitherKind(true, 3)).append(c.eitherKind(false, 2)).append(' ');
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        c.store(new java.io.DataOutputStream(bytes), true, 4);
        c.store(new java.io.DataOutputStream(bytes), false, 7);
        try { c.store(new java.io.DataOutputStream(bytes), true, 10); } catch (NullPointerException e) { o.append("npe"); }
        o.append(Arrays.toString(bytes.toByteArray()));
        o.append(' ').append(c.levels("LOW")).append(c.levels("HIGH"));
        o.append(' ').append(c.lateConstructor(" x ", 3)).append(c.lateConstructor("", 0));
        o.append(' ').append(c.anonymous(1, Arrays.asList("ccc", "a", "bb"))).append(c.anonymous(-2, Arrays.asList("x")));
        o.append(c.lambdas("p", 3)).append(c.lambdas("q", 5));
        for (int v : new int[]{-2, 0, 1, 2, 7}) {
            try { o.append(' ').append(c.sharedHandler(v, new int[]{6, 8, 9})); }
            catch (ArithmeticException e) { o.append(" div"); }
        }
        corpus.Named named = new corpus.Named("<");
        o.append(' ').append(named.greet("ab", 2)).append(named.greet("c")).append(named.load("k", null))
            .append(named.load("k", o)).append(named.padded("x", 3)).append(named.twice(21));
        System.out.println(o);
        System.out.println(basics());
        System.out.println(flow());
    }

    static String flow() throws Throwable {
        Flow f = new Flow();
        StringBuilder o = new StringBuilder();
        for (int a = -1; a < 10; a++) o.append(f.packed(a)).append(',');
        for (int a : new int[]{-100, 0, 7, 1000, 5000}) o.append(f.sparse(a));
        for (String s : new String[]{"alpha", "beta", "gamma", "delta", "eps", "zeta", ""}) o.append(f.strsw(s));
        java.lang.invoke.MethodHandle length = java.lang.invoke.MethodHandles.lookup().findVirtual(
            String.class, "length", java.lang.invoke.MethodType.methodType(int.class));
        try { o.append(f.poly(length, "four")); } catch (Throwable e) { o.append(e.getClass().getSimpleName()); }
        java.io.PrintStream saved = System.out;
        java.io.ByteArrayOutputStream captured = new java.io.ByteArrayOutputStream();
        System.setOut(new java.io.PrintStream(captured));
        try { for (int a : new int[]{1, 3, 4, 9}) o.append(Flow.fin(a)).append(','); } finally { System.setOut(saved); }
        // (one 0 that is the counter's start and two variables' null)
        o.append(Flow.nil(0, new String[0])).append(',').append(Flow.nil(1, new String[]{"a"})).append(',')
            .append(Flow.nil(3, new String[]{"a", "b", "c"})).append(';');
        o.append(captured.toString().replace('\n', '|'));
        o.append(f.whileTry(Arrays.asList("1", "x", "30", "40", "5").iterator()));
        java.util.ArrayList<Object> sink = new java.util.ArrayList<>();
        o.append(f.manyArgs(sink, 3) != null).append(sink.size()).append(' ');
        o.append(f.cmpValue(1, 2)).append(f.cmpValue(2, 2)).append(f.cmpValue(3, 2));
        for (boolean a : new boolean[]{true, false}) for (boolean b : new boolean[]{true, false}) o.append(f.bools(a, b) ? 'T' : 'F');
        o.append(f.chars("q")).append(f.chars("Q")).append(f.chars("{"));
        o.append(f.longs(1L << 40)).append(f.longs(-1L)).append(f.longs(3L)).append(' ').append(f.fl(2f)).append(f.fl(-0.5f));
        o.append(f.instance(new int[4])).append(f.instance(Arrays.asList(1, 2))).append(f.instance("s"));
        o.append(' ').append(f.members(3, 5)).append(f.members(9, -2));
        o.append(' ').append(f.elsewhere(4));
        o.append(' ').append(f.computed()).append(f.lateNew(true, 1)).append(f.lateNew(false, 2));
        StringBuilder log = new StringBuilder();
        for (int v : new int[]{1, 7, -1, -2}) o.append(' ').append(f.resources(log, v));
        for (int n : new int[]{0, 2, 4, 9}) o.append(' ').append(f.finLoop(log, n));
        for (int i : new int[]{-1, 0, 1, 5}) {
            try { o.append(' ').append(f.finReturn(log, new int[]{4, 2}, i)); }
            catch (RuntimeException e) { o.append(e.getClass().getSimpleName()); }
        }
        o.append(' ').append(log);
        for (String s : new String[]{"Aa", "BB", "one", "two", "stop", "x", "C#"}) o.append(' ').append(f.strsw2(s, 2));
        o.append(' ').append(f.dirs());
        for (int v : new int[]{4, -3}) {
            try { o.append(' ').append(f.useLike(log, v)); }
            catch (RuntimeException e) { o.append(e.getMessage()); }
        }
        o.append(log);
        for (int k : new int[]{0, 1, 2, 3, 4}) {
            try { o.append(',').append(Flow.closeQuietly(k)); }
            catch (Throwable e) { o.append(',').append(e.getClass().getSimpleName()); }
        }
        for (int k : new int[]{5, -1, -2}) {
            try { o.append(',').append(Flow.catchSneaky(k)); }
            catch (Throwable e) { o.append(',').append(e.getClass().getSimpleName()).append(':').append(e.getMessage()); }
        }
        for (int k : new int[]{5, 1, -2, 0}) {
            o.append(',').append(Flow.catchCondCall(new int[]{0}, k, 15));
        }
        for (int k : new int[]{3, -1, -2}) {
            try { o.append(',').append(Flow.<RuntimeException>rethrowSwapped(k)); }
            catch (Throwable e) { o.append(',').append(e.getClass().getSimpleName()).append(':').append(e.getMessage()); }
        }
        o.append(',').append(Flow.doubleSeed(1, 20.0)).append(',').append(Flow.doubleSeed(1, 55.0)).append(',').append(Flow.doubleSeed(0, 33.5));
        o.append(',').append(Flow.floatLoop(0, 2.5f)).append(',').append(Flow.floatLoop(4, 2.5f));
        o.append(',').append(Flow.charOrEof("ab/c", 0)).append(',').append(Flow.charOrEof("ab/c", 2)).append(',').append(Flow.charOrEof("ab/c", 9));
        o.append(',').append(Flow.negShort(Short.MIN_VALUE, new byte[]{5})).append(',').append(Flow.negShort((short) 1, new byte[]{5})).append(',').append(Flow.negShort((short) 0, new byte[]{-3}));
        o.append(',').append(Flow.narrowStores(true, 300)).append(',').append(Flow.narrowStores(false, 300));
        o.append(',').append(Flow.boolToWide(true, 10L)).append(',').append(Flow.boolToWide(false, 10L));
        o.append(',').append(Flow.catchOrBytes(7)).append(',').append(Flow.catchOrBytes(-3));
        o.append(',').append(Flow.charAsIntOverload("Az"));
        o.append(',').append(Flow.dualOverload("hi"));
        o.append(',').append(Flow.<Integer>boundedPick(77)).append(',').append(Flow.<Integer>boundedPick(null));
        for (Object x : new Object[]{"hey", null, 42}) {
            try { o.append(',').append(Flow.guardedCast(x)); }
            catch (Throwable e) { o.append(',').append(e.getClass().getSimpleName()).append(':').append(e.getMessage()); }
        }
        o.append(',').append(f.taggedCheck(5));
        o.append(',').append(Flow.paramAnnotated("hi", 7, Arrays.asList("p", "q"), 10, 20));
        java.lang.annotation.Annotation[][] pa = Flow.class
            .getMethod("paramAnnotated", String.class, int.class, java.util.List.class, int[].class)
            .getParameterAnnotations();
        o.append(',').append(pa[0].length).append(pa[1].length).append(pa[2].length).append(pa[3].length);
        return o.toString();
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    static String basics() throws Exception {
        Basics<String> b = new Basics<>();
        StringBuilder o = new StringBuilder();
        for (int a = 0; a < 6; a++) o.append(b.sw(a)).append(',');
        for (int a : new int[]{10, 1000, 100000, 7}) o.append(b.sparse(a));
        for (String s : new String[]{"aa", "bb", "cc", ""}) o.append(b.strsw(s));
        b.syncm();
        o.append(' ').append(b.syncb("lock")).append(b.syncb("lock")).append(b.syncb("lock")).append(b.flags);
        for (int i : new int[]{0, 1, 2, 9}) o.append(b.nestedTry(new int[]{0, 5, -1}, i)).append(',');
        for (int n : new int[]{3, 7, 150}) o.append(b.loops(n)).append(',');
        o.append(((java.util.Comparator) b.anon()).compare("abc", "d")).append(' ');
        for (int a : new int[]{-1, 1, 5}) for (int c : new int[]{0, 1, -1}) for (Object x : new Object[]{null, "s", 3})
            o.append(b.cond(a, c, x) ? 'T' : 'F');
        o.append(b.math(3, 99L, 1.5f, 2.25, (byte) -4, 'q', (short) 12)).append(' ');
        Object[] arrays = b.arrays(2);
        o.append(Arrays.deepToString(new Object[]{arrays[0], arrays[1], arrays[2], arrays[3]})).append(arrays[4]).append(arrays[5]);
        o.append(b.shifts(-64, 3, -1L << 40)).append(b.shifts(1 << 20, 2, 12345678901L)).append(' ');
        o.append(b.concat(4, "x", -9L)).append(Basics.gen(Arrays.asList(null, "g", "h"), "d")).append(Basics.gen(Arrays.asList((String) null), "d"));
        for (int a : new int[]{-20, -1, 1, 20}) o.append(b.ternNest(a));
        try { b.thrower(-3); } catch (IllegalArgumentException e) { o.append(e.getMessage()); }
        b.thrower(8);
        o.append(b.flags).append(b.wide(1L << 33, 2.5, 7L)).append(' ');
        o.append(b.cmp(1, 2, 2f, 1.0)).append(b.cmp(0, 0, 2f, 1.0)).append(b.cmp(3, 2, 2f, 1.0)).append(b.cmp(1, 2, 1f, 3.0));
        java.io.PrintStream saved = System.out;
        java.io.ByteArrayOutputStream captured = new java.io.ByteArrayOutputStream();
        System.setOut(new java.io.PrintStream(captured));
        try { b.lam(5, "z").run(); } finally { System.setOut(saved); }
        o.append(captured.toString().trim());
        try { b.tryit("/nonexistent/asc-roundtrip"); } catch (java.io.IOException e) { o.append("io"); }
        return o.toString();
    }
}
