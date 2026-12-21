#include <android/binder_ibinder.h>
#include <android/binder_manager.h>
#include <android/binder_parcel.h>
#include <android/binder_process.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <unistd.h>

static constexpr char name[] = "org.galwear.probe.echo";
static constexpr char descriptor[] = "org.galwear.probe.IEcho";
static constexpr transaction_code_t code = FIRST_CALL_TRANSACTION;
static void* create(void* args) { return args; }
static void destroy(void*) {}
static binder_status_t transact(AIBinder*, transaction_code_t c,
                                const AParcel* in, AParcel* out) {
    if (c != code) return STATUS_UNKNOWN_TRANSACTION;
    int32_t nonce;
    binder_status_t s = AParcel_readInt32(in, &nonce);
    if (s != STATUS_OK) return s;
    s = AParcel_writeInt32(out, nonce);
    if (s != STATUS_OK) return s;
    return AParcel_writeInt32(out, static_cast<int32_t>(getpid()));
}
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    const AIBinder_Class* cls = AIBinder_Class_define(descriptor, create, destroy, transact);
    if (!cls) return 1;
    if (!strcmp(argv[1], "server")) {
        AIBinder* b = AIBinder_new(cls, nullptr);
        if (!b) return 1;
        if (AServiceManager_checkService(name)) return 1;
        if (AServiceManager_addService(b, name) != STATUS_OK) return 1;
        ABinderProcess_setThreadPoolMaxThreadCount(1);
        ABinderProcess_joinThreadPool();
        AIBinder_decStrong(b);
        return 1;
    }
    if (strcmp(argv[1], "client")) return 2;
    AIBinder* b = AServiceManager_checkService(name);
    if (!b) return 1;
    AParcel *in = nullptr, *out = nullptr;
    constexpr int32_t nonce = 0x12345678;
    int32_t reply = 0, pid = 0;
    bool ok = AIBinder_associateClass(b, cls) &&
        AIBinder_prepareTransaction(b, &in) == STATUS_OK &&
        AParcel_writeInt32(in, nonce) == STATUS_OK &&
        AIBinder_transact(b, code, &in, &out, 0) == STATUS_OK &&
        AParcel_readInt32(out, &reply) == STATUS_OK &&
        AParcel_readInt32(out, &pid) == STATUS_OK &&
        reply == nonce && pid > 0 && pid != getpid();
    if (in) AParcel_delete(in);
    if (out) AParcel_delete(out);
    AIBinder_decStrong(b);
    std::printf("{\"echo_passed\":%s,\"server_pid\":%d,\"client_pid\":%d}\n",
                ok ? "true" : "false", pid, static_cast<int>(getpid()));
    return !ok;
}
