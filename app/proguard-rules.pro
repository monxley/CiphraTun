# gomobile-generated Xray bindings are reached via reflection.
-keep class libXray.** { *; }
-keep class go.** { *; }
-dontwarn libXray.**
-dontwarn go.**
