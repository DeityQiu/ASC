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
    String fetch(int n) throws IOException { if (n > 3) throw new IOException("x"); return "ok"; }
}
