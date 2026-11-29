// Optional native Windows DirectStorage bridge. It only reads into CPU memory.
// The caller owns input handles and buffers until each synchronous call returns.
#include <windows.h>
#include <dstorage.h>
#include <wrl/client.h>
#include <memory>
#include <vector>
#include <new>
#include <atomic>
#include <cstring>
using Microsoft::WRL::ComPtr;

struct FileContext { ComPtr<IDStorageFile> file; };
struct ThreadQueue {
    ComPtr<IDStorageQueue1> queue;
    ComPtr<IDStorageStatusArray> status;
    HANDLE completion = nullptr;

    ~ThreadQueue() {
        if (completion) CloseHandle(completion);
    }
};
static ComPtr<IDStorageFactory> factory() { static ComPtr<IDStorageFactory> singleton = [](){ ComPtr<IDStorageFactory> f; if (FAILED(DStorageGetFactory(IID_PPV_ARGS(&f)))) f.Reset(); return f; }(); return singleton; }
static thread_local std::unique_ptr<ThreadQueue> existing;
static std::atomic<bool> native_disabled{false};
static std::atomic<unsigned> active_reads{0};
static std::atomic<unsigned long long> active_bytes{0};
static constexpr unsigned MAX_REQUEST_BYTES = 16u * 1024u * 1024u;
static constexpr unsigned long long MAX_STAGING_BYTES = 64ull * 1024ull * 1024ull;
#ifdef VICTORY_DS_TEST_OBSERVE
static std::atomic<unsigned long long> peak_bytes{0};
static std::atomic<unsigned> peak_slots{0};
template<class T> static void mark_peak(std::atomic<T>& peak, T value) {
    auto old = peak.load(std::memory_order_relaxed);
    while (old < value && !peak.compare_exchange_weak(old, value, std::memory_order_relaxed)) {}
}
#endif
// Values are process-wide, initialized once. Invalid/out-of-range values use
// the old defaults. The aggregate budget remains fixed for every slot count.
static unsigned env_unsigned(const wchar_t* name, unsigned fallback, unsigned low, unsigned high) {
    wchar_t value[24]{};
    const DWORD n = GetEnvironmentVariableW(name, value, 24);
    if (!n || n >= 24) return fallback;
    unsigned number = 0;
    for (DWORD i = 0; i < n; ++i) {
        if (value[i] < L'0' || value[i] > L'9') return fallback;
        const unsigned digit = unsigned(value[i] - L'0');
        if (number > (high - digit) / 10u) return fallback;
        number = number * 10u + digit;
    }
    return number >= low && number <= high ? number : fallback;
}
static unsigned slot_limit() { static const unsigned value = env_unsigned(L"VICTORY_DSTORAGE_NATIVE_SLOTS", 4, 1, 16); return value; }
static unsigned slot_wait_ms() { static const unsigned value = env_unsigned(L"VICTORY_DSTORAGE_NATIVE_WAIT_MS", 0, 0, 20); return value; }
// Optional runtime diagnostic ABI. Old callers can ignore this export.
extern "C" __declspec(dllexport) void __stdcall victory_ds_get_limits(UINT32* slots, UINT32* wait_ms, UINT64* staging_bytes) noexcept {
    if (slots) *slots = slot_limit();
    if (wait_ms) *wait_ms = slot_wait_ms();
    if (staging_bytes) *staging_bytes = MAX_STAGING_BYTES;
}
#ifdef VICTORY_DS_TEST_OBSERVE
extern "C" __declspec(dllexport) unsigned __stdcall victory_ds_test_slot_limit() { return slot_limit(); }
extern "C" __declspec(dllexport) unsigned __stdcall victory_ds_test_wait_ms() { return slot_wait_ms(); }
extern "C" __declspec(dllexport) unsigned __stdcall victory_ds_test_peak_slots() { return peak_slots.load(); }
extern "C" __declspec(dllexport) unsigned long long __stdcall victory_ds_test_peak_bytes() { return peak_bytes.load(); }
#endif
static bool try_acquire(unsigned size) {
    unsigned slots = active_reads.load(std::memory_order_relaxed);
    do { if (slots >= slot_limit()) return false; }
    while (!active_reads.compare_exchange_weak(slots, slots + 1, std::memory_order_acq_rel));
    auto bytes = active_bytes.load(std::memory_order_relaxed);
    do {
        if (bytes > MAX_STAGING_BYTES - size) {
            active_reads.fetch_sub(1, std::memory_order_release);
            return false;
        }
    } while (!active_bytes.compare_exchange_weak(bytes, bytes + size, std::memory_order_acq_rel));
#ifdef VICTORY_DS_TEST_OBSERVE
    mark_peak(peak_bytes, bytes + size);
    mark_peak(peak_slots, active_reads.load(std::memory_order_relaxed));
#endif
    return true;
}
struct Slot {
    unsigned size;
    ~Slot() {
        active_bytes.fetch_sub(size, std::memory_order_release);
        active_reads.fetch_sub(1, std::memory_order_release);
    }
};
static ThreadQueue* thread_queue() {
    if (existing) return existing.get();
    auto f=factory(); if (!f) return nullptr;
    auto q=std::make_unique<ThreadQueue>();
    DSTORAGE_QUEUE_DESC desc{}; desc.SourceType=DSTORAGE_REQUEST_SOURCE_FILE;
    desc.Capacity=DSTORAGE_MIN_QUEUE_CAPACITY; desc.Priority=DSTORAGE_PRIORITY_NORMAL;
    desc.Name="victory-native-read";
    if (FAILED(f->CreateQueue(&desc,IID_PPV_ARGS(&q->queue)))) return nullptr;
    if (FAILED(f->CreateStatusArray(1,"victory-native-status",IID_PPV_ARGS(&q->status)))) return nullptr;
    q->completion = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!q->completion) return nullptr;

    existing=std::move(q); return existing.get();
}
static bool same_file(const BY_HANDLE_FILE_INFORMATION& a, const BY_HANDLE_FILE_INFORMATION& b) {
    return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber && a.nFileIndexHigh==b.nFileIndexHigh && a.nFileIndexLow==b.nFileIndexLow;
}
// Open by the actual existing handle's final path, and fail closed if it was
// replaced/renamed while reopened. Rust retains the original handle for fallback.
extern "C" __declspec(dllexport) HRESULT __stdcall victory_ds_open(HANDLE handle, void** result) noexcept {
 try {
    if (!result || !handle || handle==INVALID_HANDLE_VALUE) return E_INVALIDARG;
    *result=nullptr;
    if (native_disabled.load(std::memory_order_acquire)) return E_ABORT;
    BY_HANDLE_FILE_INFORMATION original{}; if(!GetFileInformationByHandle(handle,&original)) return HRESULT_FROM_WIN32(GetLastError());
    auto chars=GetFinalPathNameByHandleW(handle,nullptr,0,FILE_NAME_NORMALIZED);
    if(!chars || chars>32767) return E_FAIL;
    std::vector<wchar_t> path(chars+1);
    auto got=GetFinalPathNameByHandleW(handle,path.data(),static_cast<DWORD>(path.size()),FILE_NAME_NORMALIZED);
    if(!got || got>=path.size()) return E_FAIL;
    auto f=factory(); if(!f) return E_FAIL;
    auto ctx=std::make_unique<FileContext>();
    auto hr=f->OpenFile(path.data(),IID_PPV_ARGS(&ctx->file)); if(FAILED(hr)) return hr;
    BY_HANDLE_FILE_INFORMATION reopened{}; hr=ctx->file->GetFileInformation(&reopened);
    if(FAILED(hr) || !same_file(original,reopened)) return E_FAIL;
    *result=ctx.release(); return S_OK;
 } catch (...) { return E_OUTOFMEMORY; }
}
// A request writes only to bridge-owned staging, never to the caller. If it
// times out, move the entire queue, file reference, and staging into a leaked
// quarantine allocation: driver access remains valid even after fallback and
// during process shutdown. The OS reclaims this memory when the process ends.
struct Pending {
    std::unique_ptr<ThreadQueue> queue;
    ComPtr<IDStorageFile> file;
    std::vector<unsigned char> bytes;
};
#ifndef VICTORY_DS_TIMEOUT_MS
#define VICTORY_DS_TIMEOUT_MS 5000
#endif
extern "C" __declspec(dllexport) HRESULT __stdcall victory_ds_read(void* context, void* out, UINT32 size, UINT64 offset) noexcept {
    if (!context || (!out && size)) return E_INVALIDARG;
    if (!size) return S_OK;
#ifdef VICTORY_DS_TEST_BUSY_THEN_FAILURES
    // Test-only deterministic failure sequence; never compile this into a shipped bridge.
    static std::atomic<unsigned> injection_step{0};
    switch (injection_step.fetch_add(1, std::memory_order_relaxed)) {
    case 0: return HRESULT_FROM_WIN32(ERROR_BUSY);
    case 1: return E_FAIL;
    case 2: return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    default: return E_ABORT;
    }
#endif
    if (native_disabled.load(std::memory_order_acquire)) return E_ABORT;
    if (size > MAX_REQUEST_BYTES) return E_OUTOFMEMORY;
    const ULONGLONG slot_deadline = GetTickCount64() + slot_wait_ms();
    while (!try_acquire(size)) {
        if (native_disabled.load(std::memory_order_acquire)) return E_ABORT;
        if (GetTickCount64() >= slot_deadline) return HRESULT_FROM_WIN32(ERROR_BUSY);
        Sleep(1);
    }
    Slot slot{size};
    if (native_disabled.load(std::memory_order_acquire)) return E_ABORT;
    ThreadQueue* t = nullptr;
    std::unique_ptr<Pending> pending;
    try {
        t = thread_queue();
        if (!t) return E_FAIL;
        pending = std::make_unique<Pending>();
        pending->bytes.resize(size);
        pending->file = static_cast<FileContext*>(context)->file;
    } catch (...) { return E_OUTOFMEMORY; }
    DSTORAGE_REQUEST r{}; r.Options.SourceType=DSTORAGE_REQUEST_SOURCE_FILE;
    r.Options.DestinationType=DSTORAGE_REQUEST_DESTINATION_MEMORY;
    r.Options.CompressionFormat=DSTORAGE_COMPRESSION_FORMAT_NONE;
    r.Source.File.Source=pending->file.Get(); r.Source.File.Offset=offset; r.Source.File.Size=size;
    r.Destination.Memory.Buffer=pending->bytes.data(); r.Destination.Memory.Size=size;
    t->queue->EnqueueRequest(&r);
    t->queue->EnqueueStatus(t->status.Get(), 0);
    t->queue->EnqueueSetEvent(t->completion);
    t->queue->Submit();
#if defined(VICTORY_DS_TEST_STALL)
    Sleep(VICTORY_DS_TIMEOUT_MS);
    const DWORD result = WAIT_TIMEOUT;
#else
    const DWORD result = WaitForSingleObject(t->completion, VICTORY_DS_TIMEOUT_MS);
#endif
    HRESULT hr = result == WAIT_FAILED ? HRESULT_FROM_WIN32(GetLastError())
                                      : HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    if (result == WAIT_OBJECT_0) {
        hr = t->status->GetHResult(0);
        if (hr != E_PENDING) {
            if (SUCCEEDED(hr)) std::memcpy(out, pending->bytes.data(), size);
            return hr;
        }
    }
    // Retain the event as well as the queue and data if native completion was
    // not verified. A timeout or failed wait cannot cancel a pending write.
    native_disabled.store(true, std::memory_order_release);
    pending->queue = std::move(existing);
    (void)pending.release();
    return hr;
}
extern "C" __declspec(dllexport) void __stdcall victory_ds_close(void* context) noexcept {
    delete static_cast<FileContext*>(context);
}
