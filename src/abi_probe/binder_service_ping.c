#include <android/binder_ibinder.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <stdio.h>

/* Platform lookup is not exposed by the public NDK headers.
 * Resolve it explicitly; no registration or SELinux changes. */
typedef AIBinder *(*check_service_fn)(const char *);

int main(void) {
    void *lib = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    check_service_fn check = lib ?
        (check_service_fn)dlsym(lib, "AServiceManager_checkService") : NULL;
    AIBinder *binder = check ? check("activity") : NULL;
    bool remote = binder && AIBinder_isRemote(binder);
    binder_status_t result = remote ? AIBinder_ping(binder) : STATUS_UNKNOWN_ERROR;
    printf("{\"service\":\"activity\",\"lookup_available\":%s,"
           "\"service_found\":%s,\"remote\":%s,\"ping_status\":%d,"
           "\"remote_ping_passed\":%s,\"r800_runtime_tested\":false}\n",
           check ? "true" : "false", binder ? "true" : "false",
           remote ? "true" : "false", (int)result,
           remote && result == STATUS_OK ? "true" : "false");
    if (binder) AIBinder_decStrong(binder);
    if (lib) dlclose(lib);
    return !(remote && result == STATUS_OK);
}
