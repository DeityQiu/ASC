package corpus;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;

/** Control-flow shapes: monitors, try regions, continue and labelled jumps. */
public class Control {
    int count;
    final Object lock = new Object();

    public void syncPlain(Object o) {
        synchronized (o) { count++; }
        count--;
    }
    public int syncNested(Object a, Object b) {
        synchronized (a) {
            count++;
            synchronized (b) { count += 2; }
            count += 3;
        }
        return count;
    }
    public int syncLoop(List<String> items) {
        int n = 0;
        synchronized (lock) {
            for (String s : items) { if (s.isEmpty()) continue; n += s.length(); }
        }
        return n;
    }
    // The outer catch block does not look at what it caught: it is plain
    // code, which the try inside (covered by it as well) jumps out to.
    public String ignored(String s, int n) {
        String r = "none";
        try {
            r = s.trim();
            if (r.isEmpty()) {
                try {
                    r = fetch(n);
                } catch (IOException e) {
                    r = "io" + e.getMessage().length();
                }
                r = r + n;
            }
        } catch (Throwable t) {
            r = null;
        }
        return r;
    }
    // what is thrown inside the block is caught outside it: the lock is
    // given back on the way, by a handler that throws the exception on
    public int syncCaught(Object o, int n) {
        try {
            synchronized (o) {
                if (n > 2) throw new IllegalStateException("n");
                count += n;
            }
            return count;
        } catch (IllegalStateException e) {
            return -n;
        }
    }
    public int syncTry(String s) {
        synchronized (this) {
            try { return Integer.parseInt(s); } catch (NumberFormatException e) { count = -1; }
        }
        return 0;
    }
    public int twoStatements(int[] a, int i) {
        int r;
        try { r = a[i]; r = r / i; r += a[r]; } catch (RuntimeException e) { r = -1; }
        return r * 2;
    }
    public int separateCatches(String s) {
        try {
            return Integer.parseInt(s) / s.length();
        } catch (NumberFormatException e) {
            return -1;
        } catch (ArithmeticException e) {
            return -2;
        }
    }
    public int tryFinally(InputStream in) throws IOException {
        int r = 0;
        try { r = in.read(); } finally { in.close(); }
        return r;
    }
    public int tryInLoop(String[] parts) {
        int total = 0;
        for (String part : parts) {
            try { total += Integer.parseInt(part); } catch (NumberFormatException e) { break; }
            total++;
        }
        return total;
    }
    public int tryAroundLoop(String[] parts) {
        int total = 0;
        try {
            for (String part : parts) { total += Integer.parseInt(part); }
            total *= 2;
        } catch (NumberFormatException e) { total = -1; }
        return total;
    }
    public int tryIf(String s, int k) {
        int r = 1;
        try {
            if (k > 0) { r = Integer.parseInt(s); } else { r = s.length(); }
            r += k;
        } catch (RuntimeException e) { r = 0; }
        return r;
    }
    public int continues(int[] a) {
        int s = 0;
        for (int i = 0; i < a.length; i++) {
            if (a[i] < 0) continue;
            if (a[i] == 0) { s--; continue; }
            s += a[i];
            if (s > 100) s = 0;
        }
        return s;
    }
    public int labelledContinue(int[][] m) {
        int s = 0;
        outer:
        for (int i = 0; i < m.length; i++) {
            for (int j = 0; j < m[i].length; j++) {
                if (m[i][j] < 0) continue outer;
                s += m[i][j];
            }
            s++;
        }
        return s;
    }
    public int labelledBreak(int[][] m) {
        int s = 0;
        outer:
        for (int i = 0; i < m.length; i++) {
            for (int j = 0; j < m[i].length; j++) {
                if (m[i][j] < 0) break outer;
                s += m[i][j];
            }
            s++;
        }
        return s + 1;
    }
    public boolean sharedTail(boolean r, String s) {
        return r ? s != null : !r;
    }
    public String retry(int n) {
        while (true) {
            try { return fetch(n); } catch (IOException e) { if (--n < 0) return null; }
        }
    }
    public int[][] jagged(int n) {
        int[][] rows = new int[n][];
        for (int i = 0; i < n; i++) rows[i] = new int[i + 1];
        return rows;
    }
    public int switchInIf(String[] args, int level) {
        int r = 0;
        if (args != null && args.length > 0) {
            switch (args[0].length()) {
                case 1: if (level < 31) break; return 1;
                case 2: if (level < 29) break; return 2;
                case 3: if (level < 26) break; return 3;
                case 4: r = 4; break;
                case 5: r = 5;
                default: return -1 - r;
            }
            r = 10;
        }
        return r + level;
    }
    public int breakInSwitch(int[] codes) {
        int total = 0;
        for (int code : codes) {
            switch (code) {
                case 0: continue;
                case 1: total += 1; break;
                case 2: total += 20; if (total > 50) return -total; break;
                case 3: total += 3;
                case 4: total += 4; break;
                case 5: break;
                default: total = -1;
            }
            if (total < 0) break;
            total *= 2;
        }
        return total;
    }
    public boolean sameItems(int[] a, Object other) {
        if (this == other) return true;
        if (other instanceof int[] b && a.length == b.length) {
            for (int i = 0; i < a.length; i++) { if (a[i] != b[i]) return false; }
            return true;
        }
        return false;
    }
    public String firstLong(List<String> items, int min) {
        String found = null;
        for (String s : items) { if (s.length() >= min) { found = s; break; } }
        if (found == null) found = "none";
        return found + items.size();
    }
    public int cached(int[] cache, int index) {
        int value;
        compute: {
            if (cache != null && index < cache.length) {
                value = cache[index];
                if (value != 0) break compute;
            }
            value = index * 31 + 7;
            count++;
        }
        return value + count;
    }
    public int stateful(String a, String b, boolean flag) {
        boolean r;
        if (a == null || a.isEmpty()) {
            if (b != null) { if (b.length() > 2 && flag) { r = true; } else { r = b.isEmpty(); } }
            else r = flag;
        } else r = true;
        return r ? 1 : 0;
    }
    public int guarded(String s) {
        synchronized (lock) {
            if (s == null) return -1;
            if (s.isEmpty()) { count++; return 0; }
        }
        count += s.length();
        return count;
    }
    public int searchGrid(int[][] grid, int wanted) {
        int steps = 0;
        int where = -1;
        scan:
        for (int i = 0; i < grid.length; i++) {
            for (int j = 0; j < grid[i].length; j++) {
                steps++;
                if (grid[i][j] == wanted) { where = i * 100 + j; break scan; }
                if (grid[i][j] < 0) continue scan;
            }
            steps += 10;
        }
        if (where < 0) steps = -steps;
        return where * 1000 + steps;
    }
    public String eitherKind(boolean wide, int n) {
        Object acc;
        if (wide) { StringBuilder sb = new StringBuilder("w"); sb.append(n); acc = sb; }
        else { java.util.ArrayList<Integer> list = new java.util.ArrayList<>(); list.add(n); acc = list; }
        for (int i = 0; i < n; i++) {
            if (acc instanceof StringBuilder) ((StringBuilder) acc).append(i);
            else ((List<Integer>) acc).add(i);
        }
        return acc.toString();
    }
    public void store(java.io.DataOutput out, boolean flag, int level) throws IOException {
        out.writeInt(flag ? 1 : 0);
        out.writeInt(level);
        out.writeBoolean(flag);
        if (level > 9) throw null;
    }
    public enum Level {
        LOW(1, "l"), MID(5, "m"), HIGH(9, "h");
        static final int TOTAL;
        final int weight;
        final String tag;
        static { int t = 0; for (Level l : values()) t += l.weight; TOTAL = t; }
        Level(int weight, String tag) { this.weight = weight; this.tag = tag; }
        Level next() { return this == HIGH ? LOW : values()[ordinal() + 1]; }
    }
    public String levels(String name) {
        Level level = Level.valueOf(name);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 4; i++) { sb.append(level.tag).append(level.weight); level = level.next(); }
        return sb.append(Level.TOTAL).append(level.name()).append(level.ordinal()).toString();
    }
    public String lateConstructor(String s, int n) {
        StringBuilder sb = new StringBuilder(n > 2 ? s.trim() : s + n);
        java.io.File f = new java.io.File(s.isEmpty() ? "empty" : s, n > 0 ? "pos" : "neg");
        return sb.append(f.getName()).append(f.getParent()).toString();
    }
    public String anonymous(final int base, List<String> items) {
        java.util.Comparator<String> byLength = new java.util.Comparator<String>() {
            int calls;
            public int compare(String a, String b) { calls++; return a.length() - b.length() + base + count; }
            public String toString() { return "cmp" + calls + lock.getClass().getSimpleName(); }
        };
        java.util.ArrayList<String> sorted = new java.util.ArrayList<>(items);
        java.util.Collections.sort(sorted, byLength);
        Runnable bump = new Runnable() { public void run() { count += base; } };
        bump.run();
        return sorted + byLength.toString() + count;
    }
    public String lambdas(String prefix, int n) {
        java.util.function.Function<Integer, String> f = v -> prefix + v + n + count;
        java.util.function.Supplier<String> s = () -> f.apply(n) + fetchQuiet(n);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) { final int k = i; Runnable r = () -> sb.append(k).append(prefix); r.run(); }
        return s.get() + sb;
    }
    public String sharedHandler(int v, int[] a) {
        // two handlers that run into the same code, which reads the exception
        RuntimeException seen;
        try {
            if (v < 0) throw new IllegalStateException("s" + v);
            return "ok" + a[v] / (v - 1);
        } catch (IllegalStateException e) { seen = e; count++; }
        catch (ArrayIndexOutOfBoundsException e) { seen = e; }
        return seen.getClass().getSimpleName() + count;
    }
    String fetchQuiet(int n) { try { return fetch(n); } catch (IOException e) { return "io"; } }
    // a member class that code of another class creates (Flow.elsewhere)
    static class Tag { final int n; Tag(int n) { this.n = n; } }
    String fetch(int n) throws IOException { if (n > 3) throw new IOException("x"); return "ok"; }
}
