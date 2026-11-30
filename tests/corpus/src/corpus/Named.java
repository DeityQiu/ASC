package corpus;

/**
 * A class as Kotlin would describe it: the annotation is what kotlinc
 * writes (tests/test_corpus.py KotlinTests has the encoder that made d1),
 * the methods are what its declarations compile to. The corpus is Java
 * only; this is how parameter names from Kotlin metadata are tested.
 *
 *   class Named(prefix: String) {
 *       fun greet(name: String, times: Int): String
 *       fun greet(name: String): String
 *       suspend fun load(key: String): Any?
 *       fun String.padded(width: Int): String
 *       fun twice(`class`: Int): Int
 *   }
 */
@kotlin.Metadata(k = 1, mv = {1, 9, 0},
    d1 = {"\000\000\102\015\010\006\022\002\020\002\242\006\004\010\000\020\001\112\014\110\006\020\003\062\002\020\004\062\002\020\005\112\010\110\006\020\003\062\002\020\004\112\011\110\206\100\020\006\062\002\020\007\112\012\110\006\020\010\052\000\062\002\020\011\112\010\110\006\020\012\062\002\020\014"},
    d2 = {"<init>", "(Ljava/lang/String;)V", "prefix", "greet", "name", "times", "load", "key", "padded", "width", "twice", "value", "class"})
public class Named {
    final String prefix;
    public Named(String prefix) { this.prefix = prefix; }
    public String greet(String name, int times) {
        StringBuilder b = new StringBuilder(prefix);
        for (int i = 0; i < times; i++) b.append(name);
        return b.toString();
    }
    public String greet(String name) { return greet(name, 1); }
    public Object load(String key, Object continuation) { return key + (continuation == null ? "!" : "?"); }
    public String padded(String receiver, int width) {
        String s = receiver;
        while (s.length() < width) s = " " + s;
        return s;
    }
    public int twice(int value) { return value * 2; }
}
