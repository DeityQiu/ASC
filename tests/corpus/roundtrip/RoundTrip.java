import corpus.Control;
import java.io.ByteArrayInputStream;
import java.util.Arrays;

/** Calls every method of corpus.Control and prints the results on one line. */
public class RoundTrip {
    public static void main(String[] args) throws Exception {
        Control c = new Control();
        StringBuilder o = new StringBuilder();
        c.syncPlain(new Object());
        o.append(c.syncNested(new Object(), new Object())).append(' ');
        o.append(c.syncLoop(Arrays.asList("ab", "", "cde"))).append(' ');
        o.append(c.syncTry("12")).append(c.syncTry("x")).append(' ');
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
        System.out.println(o);
    }
}
