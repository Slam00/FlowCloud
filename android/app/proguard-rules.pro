# Keep JNI classes and native methods called from C/Go (libbyedpi, libhev-socks5-tunnel, libflowrouter)
-keep class io.github.dovecoteescapee.byedpi.core.TProxyService { *; }
-keep class io.github.dovecoteescapee.byedpi.core.ByeDpiProxy { *; }
-keep class io.github.dovecoteescapee.byedpi.core.AutoRouteProxy { *; }

-keepclasseswithmembernames class * {
    native <methods>;
}

# Keep fragments referenced by class name in res/xml preferences
-keep public class io.github.dovecoteescapee.byedpi.fragments.** extends androidx.fragment.app.Fragment {
    public <init>();
}

# Keep third-party preference classes inflated from res/xml
-keep class com.takisoft.preferencex.** { *; }

# Keep custom views inflated from layout XML
-keep public class io.github.dovecoteescapee.byedpi.views.** extends android.view.View {
    public <init>(android.content.Context);
    public <init>(android.content.Context, android.util.AttributeSet);
    public <init>(android.content.Context, android.util.AttributeSet, int);
}

# Keep Android entry points
-keep class io.github.dovecoteescapee.byedpi.activities.** { *; }
-keep class io.github.dovecoteescapee.byedpi.services.** { *; }

# Keep enum valueOf/values used with intent extras and preferences
-keepclassmembers enum io.github.dovecoteescapee.byedpi.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# Preserve readable stack traces
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# OkHttp optional platform classes
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
