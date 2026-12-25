#define NOMINMAX
#include <windows.h>
#include <wbemidl.h>
#include <wrl/client.h>
#include <cstdio>
#include <initializer_list>
#include <stdexcept>
#include <string>

#ifdef _MSC_VER
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")
#endif

using Microsoft::WRL::ComPtr;
using std::wstring;

struct Bstr {
    BSTR value;
    explicit Bstr(const wchar_t* s) : value(SysAllocString(s)) {
        if (!value) throw std::bad_alloc();
    }
    ~Bstr() { SysFreeString(value); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
};

void check(HRESULT hr) {
    if (FAILED(hr)) throw hr;
}

struct Field {
    const wchar_t* label;
    const wchar_t* property;
    bool bytes = false;
};

wstring readField(IWbemClassObject* item, Field f) {
    VARIANT v{};
    wstring result = L"Unavailable";
    if (SUCCEEDED(item->Get(f.property, 0, &v, nullptr, nullptr)) &&
        v.vt != VT_NULL && v.vt != VT_EMPTY &&
        SUCCEEDED(VariantChangeType(&v, &v, 0, VT_BSTR)) && v.bstrVal) {
        wstring s(v.bstrVal);
        if (f.bytes) {
            wchar_t* end = nullptr;
            double bytes = wcstod(s.c_str(), &end);
            if (end != s.c_str() && !*end) {
                wchar_t size[64];
                swprintf(size, 64, L"%.2f GiB", bytes / 1073741824.0);
                result = size;
            }
        } else if (s.find_first_not_of(L" ") != wstring::npos) {
            result = s.substr(0, s.find_last_not_of(L" ") + 1);
        }
    }
    VariantClear(&v);
    return result;
}

bool report(IWbemServices* service, const wchar_t* title, const wchar_t* query,
            std::initializer_list<Field> fields) {
    wprintf(L"\n[%ls]\n", title);
    try {
        ComPtr<IEnumWbemClassObject> rows;
        check(service->ExecQuery(Bstr(L"WQL").value, Bstr(query).value,
              WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &rows));
        unsigned count = 0;
        for (;;) {
            ComPtr<IWbemClassObject> item;
            ULONG received = 0;
            HRESULT hr = rows->Next(10000, 1, &item, &received);
            check(hr);
            if (hr == WBEM_S_TIMEDOUT) throw hr;
            if (!received) break;
            if (count++) wprintf(L"\n");
            for (auto field : fields)
                wprintf(L"  %-18ls %ls\n", field.label, readField(item.Get(), field).c_str());
        }
        if (!count) wprintf(L"  No devices reported\n");
        return true;
    } catch (HRESULT hr) {
        wprintf(L"  WMI query failed (0x%08lX)\n", static_cast<unsigned long>(hr));
        return false;
    }
}

int scan() {
    ComPtr<IWbemLocator> locator;
    ComPtr<IWbemServices> service;
    check(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                           IID_IWbemLocator, reinterpret_cast<void**>(locator.GetAddressOf())));
    check(locator->ConnectServer(Bstr(L"ROOT\\CIMV2").value, nullptr, nullptr,
                                 nullptr, 0, nullptr, nullptr, &service));
    check(CoSetProxyBlanket(service.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE,
          nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE));

    wprintf(L"WINDOWS HARDWARE REPORT\n");
    bool ok = report(service.Get(), L"Computer", L"SELECT * FROM Win32_ComputerSystem",
        {{L"Manufacturer", L"Manufacturer"}, {L"Model", L"Model"},
         {L"Usable RAM", L"TotalPhysicalMemory", true}});
    ok &= report(service.Get(), L"Processor", L"SELECT * FROM Win32_Processor",
        {{L"CPU", L"Name"}, {L"Cores", L"NumberOfCores"},
         {L"Logical processors", L"NumberOfLogicalProcessors"}});
    ok &= report(service.Get(), L"Memory modules", L"SELECT * FROM Win32_PhysicalMemory",
        {{L"Slot", L"DeviceLocator"}, {L"Capacity", L"Capacity", true},
         {L"Manufacturer", L"Manufacturer"}});
    ok &= report(service.Get(), L"Graphics", L"SELECT * FROM Win32_VideoController",
        {{L"Adapter", L"Name"}, {L"Driver version", L"DriverVersion"}});
    ok &= report(service.Get(), L"Physical disks", L"SELECT * FROM Win32_DiskDrive",
        {{L"Model", L"Model"}, {L"Capacity", L"Size", true}});
    ok &= report(service.Get(), L"Local volumes", L"SELECT * FROM Win32_LogicalDisk WHERE DriveType=3",
        {{L"Drive", L"DeviceID"}, {L"Capacity", L"Size", true}, {L"Free", L"FreeSpace", true}});
    ok &= report(service.Get(), L"Motherboard", L"SELECT * FROM Win32_BaseBoard",
        {{L"Manufacturer", L"Manufacturer"}, {L"Product", L"Product"}});
    ok &= report(service.Get(), L"BIOS", L"SELECT * FROM Win32_BIOS",
        {{L"Version", L"SMBIOSBIOSVersion"}});
    return ok ? 0 : 1;
}

int main() {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    int code = 1;
    try {
        check(hr);
        code = scan();
    } catch (HRESULT error) {
        wprintf(L"Cannot initialize WMI (0x%08lX)\n", static_cast<unsigned long>(error));
    }
    if (SUCCEEDED(hr)) CoUninitialize();
    DWORD processes[2], mode;
    if (GetConsoleProcessList(processes, 2) == 1 &&
        GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) &&
        GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode)) {
        wprintf(L"\nPress Enter to close.");
        getchar();
    }
    return code;
}
