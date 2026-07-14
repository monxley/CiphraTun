/*
 * ciphra_jni.c — JNI shim between app.ciphratun.ciphra.CiphraNative and
 * the Ciphra C ABI (ciphra.h).
 *
 * Conventions:
 *   - A CiphraDb* handle crosses the boundary as a jlong.
 *   - Errors surface as app.ciphratun.ciphra.CiphraException.
 *   - All strings are UTF-8. Passphrases arrive as jbyteArray so the
 *     Kotlin side can zero its copy; this shim zeroes its own copy after
 *     use. The engine still derives keys in its own memory — that part
 *     is Ciphra's job, not ours.
 */
#include <jni.h>
#include <stdlib.h>
#include <string.h>

#include "ciphra.h"

static void throw_ciphra_exception(JNIEnv *env, const char *message) {
    jclass cls = (*env)->FindClass(env, "app/ciphratun/ciphra/CiphraException");
    if (cls == NULL) {
        cls = (*env)->FindClass(env, "java/lang/RuntimeException");
    }
    (*env)->ThrowNew(env, cls, message != NULL ? message : "unknown ciphra error");
}

/* Copies a jbyteArray into a fresh NUL-terminated buffer. */
static char *bytes_to_cstring(JNIEnv *env, jbyteArray bytes) {
    jsize len = (*env)->GetArrayLength(env, bytes);
    char *buf = malloc((size_t)len + 1);
    if (buf == NULL) return NULL;
    (*env)->GetByteArrayRegion(env, bytes, 0, len, (jbyte *)buf);
    buf[len] = '\0';
    return buf;
}

static void wipe_and_free(char *s) {
    if (s == NULL) return;
    memset(s, 0, strlen(s));
    free(s);
}

JNIEXPORT jstring JNICALL
Java_app_ciphratun_ciphra_CiphraNative_version(JNIEnv *env, jclass cls) {
    (void)cls;
    return (*env)->NewStringUTF(env, ciphra_version());
}

JNIEXPORT jlong JNICALL
Java_app_ciphratun_ciphra_CiphraNative_open(JNIEnv *env, jclass cls,
                                            jstring data_dir,
                                            jbyteArray passphrase) {
    (void)cls;
    const char *dir = (*env)->GetStringUTFChars(env, data_dir, NULL);
    if (dir == NULL) return 0;
    char *pass = bytes_to_cstring(env, passphrase);
    if (pass == NULL) {
        (*env)->ReleaseStringUTFChars(env, data_dir, dir);
        throw_ciphra_exception(env, "out of memory");
        return 0;
    }

    char *err = NULL;
    CiphraDb *db = ciphra_open(dir, pass, &err);

    wipe_and_free(pass);
    (*env)->ReleaseStringUTFChars(env, data_dir, dir);

    if (db == NULL) {
        throw_ciphra_exception(env, err);
        ciphra_string_free(err);
        return 0;
    }
    return (jlong)(intptr_t)db;
}

JNIEXPORT jlong JNICALL
Java_app_ciphratun_ciphra_CiphraNative_openRemote(JNIEnv *env, jclass cls,
                                                  jstring addr,
                                                  jbyteArray passphrase,
                                                  jstring server_key_hex) {
    (void)cls;
    const char *addr_c = (*env)->GetStringUTFChars(env, addr, NULL);
    if (addr_c == NULL) return 0;
    const char *key_c = NULL;
    if (server_key_hex != NULL) {
        key_c = (*env)->GetStringUTFChars(env, server_key_hex, NULL);
    }
    char *pass = bytes_to_cstring(env, passphrase);
    if (pass == NULL) {
        if (key_c != NULL) (*env)->ReleaseStringUTFChars(env, server_key_hex, key_c);
        (*env)->ReleaseStringUTFChars(env, addr, addr_c);
        throw_ciphra_exception(env, "out of memory");
        return 0;
    }

    char *err = NULL;
    CiphraDb *db = ciphra_open_remote(addr_c, pass, key_c, &err);

    wipe_and_free(pass);
    if (key_c != NULL) (*env)->ReleaseStringUTFChars(env, server_key_hex, key_c);
    (*env)->ReleaseStringUTFChars(env, addr, addr_c);

    if (db == NULL) {
        throw_ciphra_exception(env, err);
        ciphra_string_free(err);
        return 0;
    }
    return (jlong)(intptr_t)db;
}

JNIEXPORT jstring JNICALL
Java_app_ciphratun_ciphra_CiphraNative_execute(JNIEnv *env, jclass cls,
                                               jlong handle, jstring sql) {
    (void)cls;
    CiphraDb *db = (CiphraDb *)(intptr_t)handle;
    const char *sql_c = (*env)->GetStringUTFChars(env, sql, NULL);
    if (sql_c == NULL) return NULL;

    char *err = NULL;
    char *json = ciphra_execute(db, sql_c, &err);
    (*env)->ReleaseStringUTFChars(env, sql, sql_c);

    if (json == NULL) {
        throw_ciphra_exception(env, err);
        ciphra_string_free(err);
        return NULL;
    }
    jstring result = (*env)->NewStringUTF(env, json);
    ciphra_string_free(json);
    return result;
}

JNIEXPORT void JNICALL
Java_app_ciphratun_ciphra_CiphraNative_close(JNIEnv *env, jclass cls,
                                             jlong handle) {
    (void)env;
    (void)cls;
    ciphra_close((CiphraDb *)(intptr_t)handle);
}
