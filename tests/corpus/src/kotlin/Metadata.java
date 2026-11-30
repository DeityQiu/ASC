package kotlin;

import java.lang.annotation.*;

/** Kotlin's annotation, as far as the corpus needs it (corpus/Named.java). */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.TYPE)
public @interface Metadata {
    int k() default 1;
    int[] mv() default {};
    String[] d1() default {};
    String[] d2() default {};
}
