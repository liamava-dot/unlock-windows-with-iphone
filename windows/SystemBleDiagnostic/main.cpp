// Created by Rui MA on 10 Oct 2026

#include <initguid.h>
#include <Windows.h>
#undef GetCurrentTime
#include <wtsapi32.h>
#include "../Bluetooth/SystemBleSession.h"
#include "../Bluetooth/PresenceAuthorization.h"
#include <winrt/Windows.Foundation.Collections.h>
#include <algorithm>
#include <charconv>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace winrt;
using namespace Windows::Foundation;
using namespace unlock_windows::system_ble;

constexpr wchar_t kDiagnosticService[] = L"UnlockWindowsSystemBleDiagnostic";
constexpr DWORD kPreparationMs = 10'000;
std::atomic<std::uint64_t> generation{0};
std::atomic<DWORD> consoleSession{0xffffffff};
handle stopEvent;
SERVICE_STATUS_HANDLE statusHandle = nullptr;
std::mutex statusMutex;

std::wstring exceptionText() {
    try { throw; }
    catch (const hresult_error& error) {
        return L"HRESULT=" + std::to_wstring(static_cast<std::uint32_t>(error.code().value)) +
            L"; " + std::wstring(error.message());
    }
    catch (const std::exception& error) { return std::wstring(to_hstring(error.what())); }
    catch (...) { return L"Unknown exception"; }
}

void require(bool condition, const wchar_t* message) {
    if (!condition) throw hresult_error(E_FAIL, message);
}

bool stopRequested(DWORD waitMs) {
    const DWORD result = WaitForSingleObject(stopEvent.get(), waitMs);
    if (result == WAIT_FAILED) throw_last_error();
    require(result == WAIT_OBJECT_0 || result == WAIT_TIMEOUT, L"Unexpected diagnostic stop-event wait result.");
    return result == WAIT_OBJECT_0;
}

struct Logger final {
    std::mutex mutex;
    std::ofstream stream;
    std::atomic<bool> failed{false};

    Logger() {
        std::wstring executable(32768, L'\0');
        const DWORD length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
        check_bool(length && length < executable.size());
        executable.resize(length);
        const auto path = std::filesystem::path(executable).parent_path() / L"SystemBleDiagnostic.log";
        stream.open(path, std::ios::binary | std::ios::app);
        require(stream.is_open(), L"Cannot open SystemBleDiagnostic.log beside the diagnostic EXE.");
    }

    void write(const std::wstring& message) noexcept {
        try {
            const auto line = L"[" + std::to_wstring(GetTickCount64()) + L" ms; pid=" +
                std::to_wstring(GetCurrentProcessId()) + L"] " + message + L"\r\n";
            OutputDebugStringW(line.c_str());
            std::lock_guard lock(mutex);
            stream << to_string(line);
            stream.flush();
            if (!stream) throw std::runtime_error("diagnostic log write failed");
        } catch (...) {
            failed = true;
            OutputDebugStringW(L"System BLE diagnostic log write failed; this run cannot pass.\n");
        }
    }
};

// Run in the signed-in user's desktop. Nothing is installed or written to disk.
// Measure the Windows notifications first, then confirm a fresh native phone result.
struct UnlockTimer final {
    DWORD session = 0;
    ULONGLONG locked = 0, wake = 0, unlocked = 0;
    bool screenOff = false, suspended = false;
    unsigned retries = 0;
    std::vector<ULONGLONG> displayTimes, resumeTimes;

    ULONGLONG requestStart() const {
        using namespace unlock_windows::saved_credential;
        Packet trace;
        if (!call(Operation::serviceDiagnostics, {}, trace, 500) || trace.result != Result::success) return 0;
        const std::string text(trace.payload.value.begin(), trace.payload.value.end());
        const auto begin = text.rfind(" BEGIN deadlineMs=");
        if (begin == std::string::npos) return 0;
        const auto tick = text.rfind("tickMs=", begin);
        if (tick == std::string::npos) return 0;
        ULONGLONG start = 0;
        const auto parsed = std::from_chars(text.data() + tick + 7, text.data() + begin, start);
        return parsed.ec == std::errc{} && start >= locked && start <= unlocked ? start : 0;
    }

    void record(HWND window) {
        using namespace unlock_windows::saved_credential;
        Packet reply;
        std::optional<LastUnlockSummary> last;
        if (session != WTSGetActiveConsoleSessionId() ||
            !call(Operation::lastUnlockStatus, {}, reply, 500) || reply.result != Result::success ||
            !decodeLastUnlock(reply.payload.value.data(), reply.payload.value.size(), last) || !last ||
            last->completedAt <= locked || last->completedAt < wake || last->completedAt > GetTickCount64()) {
            if (++retries < 5) return;
            std::cout << "Skipped: no matching successful phone unlock.\n";
        } else {
            const auto start = requestStart();
            if (wake && wake <= unlocked) {
                auto& samples = suspended ? resumeTimes : displayTimes;
                const auto elapsed = unlocked - wake;
                samples.insert(std::upper_bound(samples.begin(), samples.end(), elapsed), elapsed);
                const auto n = samples.size();
                const auto median = (samples[(n - 1) / 2] + samples[n / 2]) / 2;
                std::cout << (suspended ? "Sleep" : "Display") << "  " << elapsed << " ms  |  n=" << n
                    << "  median=" << median << " ms  p95=" << samples[n - 1 - n / 20] << " ms";
            } else std::cout << "No wake signal";
            if (start) std::cout << "  request-to-unlock=" << unlocked - start << " ms";
            std::cout << "  RSSI=" << last->rssi << " dBm\n";
        }
        std::cout << std::flush;
        KillTimer(window, 1);
        locked = wake = unlocked = 0;
        suspended = false;
    }

    void message(HWND window, UINT msg, WPARAM event, LPARAM data) {
        const auto now = GetTickCount64();
        if (msg == WM_WTSSESSION_CHANGE && static_cast<DWORD>(data) == session) {
            if (event == WTS_SESSION_UNLOCK && locked && !unlocked) {
                unlocked = now;
                retries = 0;
                check_bool(SetTimer(window, 1, 250, nullptr) != 0);
            } else if (event == WTS_SESSION_LOCK || event == WTS_SESSION_LOGOFF ||
                       event == WTS_CONSOLE_DISCONNECT || event == WTS_REMOTE_CONNECT) {
                KillTimer(window, 1);
                locked = event == WTS_SESSION_LOCK ? now : 0;
                if (!locked || unlocked) suspended = screenOff = false;
                wake = unlocked = 0;
            }
        } else if (msg == WM_POWERBROADCAST && !unlocked) {
            if (event == PBT_APMSUSPEND) {
                suspended = true;
                wake = 0;
            } else if (event == PBT_APMRESUMESUSPEND && suspended && locked && !wake) {
                wake = now;
            } else if (event == PBT_POWERSETTINGCHANGE && data) {
                const auto setting = reinterpret_cast<const POWERBROADCAST_SETTING*>(data);
                if (!IsEqualGUID(setting->PowerSetting, GUID_CONSOLE_DISPLAY_STATE) ||
                    setting->DataLength != sizeof(DWORD)) return;
                DWORD state = 0;
                std::memcpy(&state, setting->Data, sizeof(state));
                if (state == PowerMonitorOff) {
                    screenOff = true;
                    if (locked) wake = 0;
                } else if (state == PowerMonitorOn) {
                    if (locked && screenOff && !wake) wake = now;
                    screenOff = false;
                }
            }
        } else if (msg == WM_TIMER && event == 1 && unlocked) {
            record(window);
        }
    }
};

LRESULT CALLBACK timingWindow(HWND window, UINT msg, WPARAM event, LPARAM data) noexcept {
    const auto timer = reinterpret_cast<UnlockTimer*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    try {
        if (timer) timer->message(window, msg, event, data);
    } catch (...) {
        std::wcerr << L"Timing stopped: " << exceptionText() << L"\n";
        PostQuitMessage(1);
    }
    return DefWindowProcW(window, msg, event, data);
}

int measureUnlocks() {
    UnlockTimer timer;
    check_bool(ProcessIdToSessionId(GetCurrentProcessId(), &timer.session));
    require(timer.session == WTSGetActiveConsoleSessionId(), L"Run this on the local Windows desktop.");
    WNDCLASSW type{};
    type.hInstance = GetModuleHandleW(nullptr);
    type.lpfnWndProc = timingWindow;
    type.lpszClassName = L"UnlockWithIPhoneTiming";
    check_bool(RegisterClassW(&type) != 0);
    const auto window = CreateWindowExW(0, type.lpszClassName, L"", 0, 0, 0, 0, 0,
        nullptr, nullptr, type.hInstance, nullptr);
    check_bool(window != nullptr);
    SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(&timer));
    check_bool(WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION));
    const auto display = RegisterPowerSettingNotification(window, &GUID_CONSOLE_DISPLAY_STATE, DEVICE_NOTIFY_WINDOW_HANDLE);
    check_bool(display != nullptr);
    std::cout << "Phone unlock timing | Leave running while you lock, sleep or turn off the display.\n"
                 "Wake Windows normally. Times end at session unlock. Close this window to stop.\n" << std::flush;
    MSG msg{};
    int result;
    while ((result = GetMessageW(&msg, nullptr, 0, 0)) > 0) DispatchMessageW(&msg);
    UnregisterPowerSettingNotification(display);
    WTSUnRegisterSessionNotification(window);
    DestroyWindow(window);
    return result < 0 ? 1 : static_cast<int>(msg.wParam);
}

void listEndpoints() {
    const auto items = pairedEndpoints().get();
    std::wcout << L"BLE paired endpoints:\n";
    for (const auto& item : items) {
        std::wcout << L"  name=" << item.Name().c_str() << L"\n  endpoint=" << item.Id().c_str() << L"\n";
    }
    std::wcout << L"Select the exact paired BLE endpoint ID. Names are display text only.\n";
}

struct Run final {
    std::shared_ptr<Logger> log;
    const std::uint64_t ticket = generation.load();
    const std::uint64_t started = GetTickCount64();
    const std::uint64_t deadline = started + kOperationLifetimeMs;
    std::atomic<bool> invalid{false}, passed{false};
    explicit Run(std::shared_ptr<Logger> value) : log(std::move(value)) {}
    void invalidate(const std::wstring& reason) { invalid = true; log->write(L"INVALIDATED: " + reason); }
};

IAsyncAction probe(const std::shared_ptr<Run> run, std::wstring target, int threshold, RssiScanMode mode) {
    co_await resume_background();
    const auto cancellation = co_await get_cancellation_token();
    const auto report = [run](const std::string& message) { run->log->write(std::wstring(winrt::to_hstring(message))); };
    RssiSampler sampler(report, mode);
    const std::wstring modeName = mode == RssiScanMode::active ? L"active" : L"passive";
    run->log->write(L"SCAN comparison mode=" + modeName + L"; requestStartedMs=" + std::to_wstring(run->started));
    try {
        const auto ble = uniqueEndpoint(pairedEndpoints().get(), hstring(target));
        run->log->write(L"BEGIN shared system BLE verification; selected BLE endpoint; threshold=" + std::to_wstring(threshold));
        Session session(std::wstring(ble.Id()), report);
        session.beginRequest(run->started, [run, cancellation] {
            return !run->invalid && !cancellation() && generation.load() == run->ticket &&
                WTSGetActiveConsoleSessionId() == consoleSession.load() && !run->log->failed;
        });
        verifyUnlockPresence(session, sampler, run->started, run->deadline, threshold, report);
        const auto proof = presenceEvidence(session, sampler);
        run->log->write(L"Cached-mode ANCS structure and protected Uncached CCCD verification/unsubscribe completed; RSSI=" +
            std::to_wstring(proof.proximity.rssi) + L" dBm; age=" + std::to_wstring(GetTickCount64() - proof.proximity.sampledAt) + L" ms");
        sampler.stop();
        session.close();
        require(!run->invalid && generation.load() == run->ticket && GetTickCount64() < run->deadline && !cancellation(),
            L"Diagnostic invalidated before completion");
        require(presenceFailure(proof, run->started, GetTickCount64(), run->deadline, threshold) == Failure::none,
            L"Evidence expired before diagnostic completion");
        run->passed = true;
        run->log->write(L"PASS: diagnostic evidence only; no credential or Windows unlock was requested");
    } catch (...) {
        run->log->write(L"FAIL: " + exceptionText());
        report(sampler.diagnostics());
        run->invalid = true;
    }
    run->log->write(L"SCAN result mode=" + modeName + L"; elapsedMs=" +
        std::to_wstring(GetTickCount64() - run->started) + L"; passed=" + std::to_wstring(run->passed.load()));
}
void reportState(DWORD state, DWORD error = NO_ERROR) {
    std::lock_guard lock(statusMutex);
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwControlsAccepted = state == SERVICE_RUNNING ?
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE | SERVICE_ACCEPT_POWEREVENT : 0;
    status.dwWin32ExitCode = error == NO_ERROR ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR;
    status.dwServiceSpecificExitCode = error;
    status.dwWaitHint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING ? 5000 : 0;
    check_bool(SetServiceStatus(statusHandle, &status));
}

DWORD WINAPI control(DWORD code, DWORD event, void* data, void*) noexcept {
    if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN) {
        ++generation;
        return SetEvent(stopEvent.get()) ? NO_ERROR : GetLastError();
    }
    if (code == SERVICE_CONTROL_SESSIONCHANGE && data) {
        const auto notification = static_cast<WTSSESSION_NOTIFICATION*>(data);
        if (notification->dwSessionId == consoleSession.load()) ++generation;
        return NO_ERROR;
    }
    if (code == SERVICE_CONTROL_POWEREVENT) {
        if (event == PBT_APMSUSPEND || event == PBT_APMRESUMEAUTOMATIC) ++generation;
        return NO_ERROR;
    }
    return code == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

void verifyServiceIdentity(const std::shared_ptr<Logger>& log) {
    DWORD session = 0xffffffff;
    check_bool(ProcessIdToSessionId(GetCurrentProcessId(), &session));
    handle token;
    check_bool(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token.put()));
    DWORD required = 0;
    if (GetTokenInformation(token.get(), TokenUser, nullptr, 0, &required) || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        throw hresult_error(E_FAIL, L"Cannot obtain service token SID size.");
    std::vector<std::uint8_t> bytes(required);
    check_bool(GetTokenInformation(token.get(), TokenUser, bytes.data(), required, &required));
    const bool system = IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(bytes.data())->User.Sid, WinLocalSystemSid) != FALSE;
    log->write(L"Process identity: LocalSystem=" + std::to_wstring(system) + L"; session=" + std::to_wstring(session));
    require(system && session == 0, L"This probe requires actual LocalSystem in Session 0; elevated desktop is not equivalent.");
}

void recordConsole(const std::shared_ptr<Logger>& log) {
    const DWORD session = consoleSession.load();
    require(WTSGetActiveConsoleSessionId() == session, L"Physical console changed before diagnostic start.");
    wchar_t* buffer = nullptr;
    DWORD bytes = 0;
    check_bool(WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSSessionInfoEx, &buffer, &bytes));
    const bool valid = buffer && bytes >= sizeof(WTSINFOEXW) && reinterpret_cast<WTSINFOEXW*>(buffer)->Level == 1;
    const LONG flags = valid ? reinterpret_cast<WTSINFOEXW*>(buffer)->Data.WTSInfoExLevel1.SessionFlags : -1;
    if (buffer) WTSFreeMemory(buffer);
    require(valid && (flags == WTS_SESSIONSTATE_LOCK || flags == WTS_SESSIONSTATE_UNLOCK),
        L"Console session-state evidence unavailable.");
    log->write(L"Physical console session=" + std::to_wstring(session) + L"; SessionFlags=" +
        std::to_wstring(flags) + L" (0=locked, 1=unlocked)");
}

std::wstring selectedEndpoint;
int selectedThreshold = kDefaultThreshold;
RssiScanMode selectedScanMode = RssiScanMode::passive;

void WINAPI serviceMain(DWORD, wchar_t**) noexcept {
    std::shared_ptr<Logger> log;
    try {
        statusHandle = RegisterServiceCtrlHandlerExW(kDiagnosticService, control, nullptr);
        check_bool(statusHandle != nullptr);
        reportState(SERVICE_START_PENDING);
        init_apartment(apartment_type::multi_threaded);
        log = std::make_shared<Logger>();
        verifyServiceIdentity(log);
        consoleSession = WTSGetActiveConsoleSessionId();
        require(consoleSession.load() != 0xffffffff && consoleSession.load() != 0, L"No physical-console user session for this test.");
        reportState(SERVICE_RUNNING);
        log->write(L"Preparation window: 10 seconds to lock PC/phone. This is a one-shot diagnostic, not production authentication.");
        if (!stopRequested(kPreparationMs)) {
            const auto run = std::make_shared<Run>(log);
            recordConsole(log);
            auto action = probe(run, selectedEndpoint, selectedThreshold, selectedScanMode);
            bool interrupted = false;
            while (action.Status() == AsyncStatus::Started) {
                if (stopRequested(100) ||
                    GetTickCount64() >= run->deadline || generation.load() != run->ticket) {
                    run->invalidate(L"Stop, deadline, power or console event; no late result accepted");
                    action.Cancel();
                    interrupted = true;
                    log->write(L"FAIL: pending operation invalidated. Connection cancellation/CCCD cleanup may not complete before process exit; no retry in this process.");
                    break;
                }
            }
            if (!interrupted) action.get();
            reportState(SERVICE_STOP_PENDING);
            const bool passed = !interrupted && run->passed && !run->invalid && !log->failed && generation.load() == run->ticket &&
                GetTickCount64() < run->deadline;
            log->write(passed ? L"SCM result: diagnostic succeeded" : L"SCM result: diagnostic failed/invalidated");
            reportState(SERVICE_STOPPED, passed && !log->failed ? NO_ERROR : ERROR_INVALID_DATA);
        } else {
            log->write(L"FAIL: stopped before diagnostic request started.");
            reportState(SERVICE_STOPPED, ERROR_CANCELLED);
        }
    } catch (...) {
        const auto message = L"Service diagnostic failed: " + exceptionText();
        if (log) log->write(message); else OutputDebugStringW(message.c_str());
        if (statusHandle) {
            try { reportState(SERVICE_STOPPED, ERROR_INVALID_DATA); }
            catch (...) { OutputDebugStringW(L"Cannot report diagnostic service failure to SCM.\n"); }
        }
    }
}
}

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 1 || (argc == 2 && std::wstring_view(argv[1]) == L"--timing")) return measureUnlocks();
        if (argc == 2 && std::wstring_view(argv[1]) == L"--list") {
            init_apartment(apartment_type::multi_threaded);
            listEndpoints();
            return 0;
        }
        if (argc < 3 || std::wstring_view(argv[1]) != L"--service") {
            std::wcerr << L"Usage: unlock_system_ble_diagnostic --timing | --list\n"
                L"  SCM ImagePath: unlock_system_ble_diagnostic --service <paired-BLE-endpoint-ID> [RSSI-threshold] [--scan-mode passive|active]\n"
                L"  Service name: " << kDiagnosticService << L"\n";
            return 2;
        }
        selectedEndpoint = argv[2];
        require(!selectedEndpoint.empty(), L"Paired BLE endpoint ID required.");
        bool thresholdSeen = false, modeSeen = false;
        for (int i = 3; i < argc; ++i) {
            const std::wstring_view argument(argv[i]);
            if (argument == L"--scan-mode") {
                require(!modeSeen && i + 1 < argc, L"Specify --scan-mode once, followed by passive or active.");
                const std::wstring_view value(argv[++i]);
                require(value == L"passive" || value == L"active", L"Scan mode must be passive or active.");
                selectedScanMode = value == L"active" ? RssiScanMode::active : RssiScanMode::passive;
                modeSeen = true;
            } else {
                require(!thresholdSeen, L"Specify at most one RSSI threshold.");
                std::size_t consumed = 0;
                selectedThreshold = std::stoi(std::wstring(argument), &consumed);
                require(consumed == argument.size() && validThreshold(selectedThreshold),
                    L"RSSI threshold outside supported slider range.");
                thresholdSeen = true;
            }
        }
        stopEvent.attach(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        check_bool(static_cast<bool>(stopEvent));
        SERVICE_TABLE_ENTRYW table[]{{const_cast<wchar_t*>(kDiagnosticService), serviceMain}, {nullptr, nullptr}};
        check_bool(StartServiceCtrlDispatcherW(table));
        return 0;
    } catch (...) {
        const auto message = exceptionText() + L"\n";
        OutputDebugStringW(message.c_str());
        std::wcerr << message;
        return 1;
    }
}
