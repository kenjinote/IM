// QuicP2P.cpp - Minimal QUIC P2P chat (Win32 + MsQuic + simple UI)
// Build: /DUNICODE /D_UNICODE
// Link: msquic.lib, ws2_32.lib, crypt32.lib, ncrypt.lib
// Runtime: msquic.dll required
//
// NOTE: Replace kServerCertThumbprint with your self-signed cert thumbprint from LocalMachine\My.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <windowsx.h>

#include <wincrypt.h>
#pragma comment(lib, "crypt32.lib")

#include <strsafe.h>
#include <stdint.h>
#include <string>
#include <vector>
#include <atomic>
#include <mutex>

#include <msquic.h>
#pragma comment(lib, "msquic.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ncrypt.lib")

// ---------- UI ----------
HINSTANCE g_hInst;
HWND g_hWnd, g_hMode, g_hAddr, g_hStart, g_hLog, g_hMsg, g_hSend;
enum class Mode { Server, Client };
Mode g_mode = Mode::Server;

void Logf(const wchar_t* fmt, ...) {
    wchar_t buf[2048];
    va_list ap; va_start(ap, fmt);
    StringCbVPrintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    int len = GetWindowTextLength(g_hLog);
    SendMessage(g_hLog, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessage(g_hLog, EM_REPLACESEL, FALSE, (LPARAM)buf);
    SendMessage(g_hLog, EM_REPLACESEL, FALSE, (LPARAM)L"\r\n");
}

// ---------- QUIC Globals ----------
const char* kAlpn = "p2pchat";
const uint16_t kDefaultPort = 4433; // 任意
// ここをあなたの証明書拇印（大文字・空白なし）に置換してください
// 例: L"AB12CD34..."
// PowerShell で New-SelfSignedCertificate の出力を使用
const wchar_t* kServerCertThumbprint = L"REPLACE_WITH_YOUR_CERT_THUMBPRINT";

const wchar_t* kDefaultSNI = L"p2p.local"; // 自己署名時のCNに合わせる

const QUIC_API_TABLE* MsQuic = nullptr;
HQUIC g_Registration = nullptr;
HQUIC g_Configuration = nullptr;
HQUIC g_Listener = nullptr;
HQUIC g_Connection = nullptr;  // client connection or accepted connection
HQUIC g_Stream = nullptr;

std::mutex g_sendMutex;
std::atomic<bool> g_connected{ false };

// ---------- Helpers ----------
void ShowError(HRESULT hr, const wchar_t* where) {
    Logf(L"[ERR] %s: 0x%08X", where, (unsigned)hr);
}

bool InitMsQuic() {
    if (MsQuic) return true;
    if (QUIC_FAILED(MsQuicOpen2(&MsQuic))) {
        Logf(L"MsQuicOpen2 failed");
        return false;
    }
    QUIC_REGISTRATION_CONFIG regCfg{ "P2PChat", QUIC_EXECUTION_PROFILE_LOW_LATENCY };
    if (QUIC_FAILED(MsQuic->RegistrationOpen(&regCfg, &g_Registration))) {
        Logf(L"RegistrationOpen failed");
        return false;
    }
    QUIC_BUFFER alpn{ (uint32_t)strlen(kAlpn), (uint8_t*)kAlpn };
    if (QUIC_FAILED(MsQuic->ConfigurationOpen(
        g_Registration, &alpn, 1, nullptr, 0, nullptr, &g_Configuration))) {
        Logf(L"ConfigurationOpen failed");
        return false;
    }
    return true;
}

bool ConfigureCredentialsServer() {
    QUIC_CREDENTIAL_CONFIG cred{};
    cred.Type = QUIC_CREDENTIAL_TYPE_CERTIFICATE_HASH;
    cred.Flags = QUIC_CREDENTIAL_FLAG_NONE; // Client cert not required
    QUIC_CERTIFICATE_HASH certHash{};
    // 拇印文字列(HEX)をバイナリ20byteへ
    // ここでは簡易にCryptStringToBinaryを使う
    DWORD binLen = sizeof(certHash.ShaHash);
    if (!CryptStringToBinaryW(kServerCertThumbprint, 0, CRYPT_STRING_HEXRAW, certHash.ShaHash, &binLen, nullptr, nullptr) || binLen != 20) {
        Logf(L"Invalid thumbprint format. Use HEX without spaces.");
        return false;
    }
    cred.CertificateHash = &certHash;
    if (QUIC_FAILED(MsQuic->ConfigurationLoadCredential(g_Configuration, &cred))) {
        Logf(L"ConfigurationLoadCredential(server) failed");
        return false;
    }
    return true;
}

bool ConfigureCredentialsClient_NoVerify() {
    QUIC_CREDENTIAL_CONFIG cred{};
    cred.Type = QUIC_CREDENTIAL_TYPE_NONE;
    cred.Flags = QUIC_CREDENTIAL_FLAG_CLIENT | QUIC_CREDENTIAL_FLAG_NO_CERTIFICATE_VALIDATION;
    if (QUIC_FAILED(MsQuic->ConfigurationLoadCredential(g_Configuration, &cred))) {
        Logf(L"ConfigurationLoadCredential(client) failed");
        return false;
    }
    return true;
}

// ---------- Stream Callback ----------
_IRQL_requires_max_(DISPATCH_LEVEL)
_Function_class_(QUIC_STREAM_CALLBACK)
QUIC_STATUS QUIC_API StreamCallback(HQUIC Stream, void* /*Context*/, QUIC_STREAM_EVENT* Event) {
    switch (Event->Type) {
    case QUIC_STREAM_EVENT_START_COMPLETE:
        Logf(L"[Stream] Start complete");
        break;
    case QUIC_STREAM_EVENT_RECEIVE: {
        auto buf = Event->RECEIVE.Buffers;
        for (uint32_t i = 0; i < Event->RECEIVE.BufferCount; ++i) {
            std::string s((char*)buf[i].Buffer, (char*)buf[i].Buffer + buf[i].Length);
            // UTF-8 -> UTF-16（簡易）
            int wlen = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
            std::wstring ws(wlen, 0);
            if (wlen > 0)
                MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &ws[0], wlen);
            Logf(L"[Peer] %s", ws.c_str());
        }
        break;
    }
    case QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN:
        Logf(L"[Stream] Peer send shutdown");
        break;
    case QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE:
        Logf(L"[Stream] Shutdown complete");
        MsQuic->StreamClose(Stream);
        g_Stream = nullptr;
        break;
    default:
        break;
    }
    return QUIC_STATUS_SUCCESS;
}

// ---------- Connection Callback ----------
_IRQL_requires_max_(DISPATCH_LEVEL)
_Function_class_(QUIC_CONNECTION_CALLBACK)
QUIC_STATUS QUIC_API ConnectionCallback(HQUIC Connection, void* /*Context*/, QUIC_CONNECTION_EVENT* Event) {
    switch (Event->Type) {
    case QUIC_CONNECTION_EVENT_CONNECTED:
        g_connected = true;
        Logf(L"[Conn] Connected");
        if (g_mode == Mode::Client) {
            // Client opens a bidi stream immediately
            if (QUIC_FAILED(MsQuic->StreamOpen(Connection, QUIC_STREAM_OPEN_FLAG_NONE, StreamCallback, nullptr, &g_Stream)) ||
                QUIC_FAILED(MsQuic->StreamStart(g_Stream, QUIC_STREAM_START_FLAG_IMMEDIATE))) {
                Logf(L"[Conn] Stream open/start failed");
            }
        }
        break;
    case QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED: {
        // Server receives a new stream from client
        HQUIC s = Event->PEER_STREAM_STARTED.Stream;
        MsQuic->SetCallbackHandler(s, (void*)StreamCallback, nullptr);
        g_Stream = s;
        Logf(L"[Conn] Peer stream started");
        break;
    }
    case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER:
        Logf(L"[Conn] Shutdown by peer");
        break;
    case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE:
        Logf(L"[Conn] Shutdown complete");
        g_connected = false;
        MsQuic->ConnectionClose(Connection);
        g_Connection = nullptr;
        break;
    default:
        break;
    }
    return QUIC_STATUS_SUCCESS;
}

// ---------- Listener Callback (Server) ----------
_IRQL_requires_max_(DISPATCH_LEVEL)
_Function_class_(QUIC_LISTENER_CALLBACK)
QUIC_STATUS QUIC_API ListenerCallback(HQUIC /*Listener*/, void* /*Context*/, QUIC_LISTENER_EVENT* Event) {
    switch (Event->Type) {
    case QUIC_LISTENER_EVENT_NEW_CONNECTION: {
        auto conn = Event->NEW_CONNECTION.Connection;
        MsQuic->SetCallbackHandler(conn, (void*)ConnectionCallback, nullptr);
        if (QUIC_FAILED(MsQuic->ConnectionSetConfiguration(conn, g_Configuration))) {
            Logf(L"[Listener] SetConfiguration failed");
            MsQuic->ConnectionClose(conn);
        }
        else {
            g_Connection = conn;
        }
        break;
    }
    default:
        break;
    }
    return QUIC_STATUS_SUCCESS;
}

// ---------- Start / Stop ----------
void StopAll() {
    if (g_Stream) { MsQuic->StreamShutdown(g_Stream, QUIC_STREAM_SHUTDOWN_FLAG_ABORT, 0); MsQuic->StreamClose(g_Stream); g_Stream = nullptr; }
    if (g_Connection) { MsQuic->ConnectionShutdown(g_Connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, 0); MsQuic->ConnectionClose(g_Connection); g_Connection = nullptr; }
    if (g_Listener) { MsQuic->ListenerStop(g_Listener); MsQuic->ListenerClose(g_Listener); g_Listener = nullptr; }
}

void StartServer(uint16_t port) {
    if (!InitMsQuic()) return;
    if (!ConfigureCredentialsServer()) return;

    if (QUIC_FAILED(MsQuic->ListenerOpen(g_Registration, ListenerCallback, nullptr, &g_Listener))) {
        Logf(L"ListenerOpen failed");
        return;
    }
    // Local address (0.0.0.0:port)
    QUIC_BUFFER alpnBuf{ (uint32_t)strlen(kAlpn), (uint8_t*)kAlpn };
    QUIC_ADDR addr{};
    QuicAddrSetFamily(&addr, QUIC_ADDRESS_FAMILY_INET);
    QuicAddrSetPort(&addr, port);

    // ★ 旧：ListenerStart(g_Listener, &addr)
    // ↓ 新：ALPN と addr の両方を指定
    if (QUIC_FAILED(MsQuic->ListenerStart(g_Listener, &alpnBuf, 1, &addr))) {
        Logf(L"ListenerStart failed (port in use?)");
        MsQuic->ListenerClose(g_Listener);
        g_Listener = nullptr;
        return;
    }
    Logf(L"[Server] Listening on *:%u (ALPN=%S)", port, kAlpn);
}

void StartClient(const std::wstring& host, uint16_t port) {
    if (!InitMsQuic()) return;
    if (!ConfigureCredentialsClient_NoVerify()) return;

    if (QUIC_FAILED(MsQuic->ConnectionOpen(g_Registration, ConnectionCallback, nullptr, &g_Connection))) {
        Logf(L"ConnectionOpen failed");
        return;
    }

    // 正しく UTF-16 → UTF-8 に変換
    int len = WideCharToMultiByte(CP_UTF8, 0, host.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string hostUtf8(len ? len - 1 : 0, 0);
    if (len > 0)
        WideCharToMultiByte(CP_UTF8, 0, host.c_str(), -1, &hostUtf8[0], len, nullptr, nullptr);

    // SNI は証明書のCN等と合わせるのが推奨（デモでは固定）
    if (QUIC_FAILED(MsQuic->ConnectionStart(
        g_Connection, g_Configuration, QUIC_ADDRESS_FAMILY_UNSPEC,
        hostUtf8.c_str(), port))) {
        Logf(L"ConnectionStart failed");
        MsQuic->ConnectionClose(g_Connection);
        g_Connection = nullptr;
        return;
    }
    Logf(L"[Client] Connecting to %s:%u (ALPN=%S)", host.c_str(), port, kAlpn);
}

void SendLine(const std::wstring& line) {
    if (!g_Stream || !g_connected) {
        Logf(L"(not connected)");
        return;
    }

    // UTF-16 → UTF-8
    int len = WideCharToMultiByte(CP_UTF8, 0, line.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string utf8(len ? len - 1 : 0, 0);
    if (len > 0)
        WideCharToMultiByte(CP_UTF8, 0, line.c_str(), -1, &utf8[0], len, nullptr, nullptr);

    QUIC_BUFFER qb{};
    qb.Buffer = (uint8_t*)utf8.data();
    qb.Length = (uint32_t)utf8.size();

    std::lock_guard<std::mutex> lock(g_sendMutex);
    if (QUIC_FAILED(MsQuic->StreamSend(g_Stream, &qb, 1, QUIC_SEND_FLAG_ALLOW_0_RTT, nullptr))) {
        Logf(L"StreamSend failed");
    }
    else {
        Logf(L"[You] %s", line.c_str());
    }
}

// ---------- UI ----------
void SetMode(Mode m) {
    g_mode = m;
    EnableWindow(g_hAddr, m == Mode::Client);
}

void OnStart() {
    StopAll();
    wchar_t addr[256] = L"localhost:4433";
    GetWindowText(g_hAddr, addr, 256);

    uint16_t port = kDefaultPort;
    std::wstring host = L"localhost";
    if (g_mode == Mode::Client) {
        std::wstring s(addr);
        auto pos = s.find(L':');
        if (pos != std::wstring::npos) {
            host = s.substr(0, pos);
            port = (uint16_t)_wtoi(s.substr(pos + 1).c_str());
        }
        else {
            host = s;
        }
        StartClient(host, port);
    }
    else {
        // Server
        std::wstring s(addr);
        auto pos = s.find(L':');
        if (pos != std::wstring::npos) {
            port = (uint16_t)_wtoi(s.substr(pos + 1).c_str());
        }
        StartServer(port);
        Logf(L"Server cert thumbprint = %s", kServerCertThumbprint);
    }
}

void OnSend() {
    wchar_t buf[1024];
    GetWindowText(g_hMsg, buf, 1024);
    if (wcslen(buf) > 0) {
        SendLine(buf);
        SetWindowText(g_hMsg, L"");
    }
}

LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        g_hMode = CreateWindowEx(0, L"BUTTON", L"Server", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON | WS_GROUP,
            10, 10, 80, 24, hWnd, (HMENU)1001, g_hInst, nullptr);
        SendMessage(g_hMode, BM_SETCHECK, BST_CHECKED, 0);
        HWND hClient = CreateWindowEx(0, L"BUTTON", L"Client", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON,
            100, 10, 80, 24, hWnd, (HMENU)1002, g_hInst, nullptr);

        g_hStart = CreateWindowEx(0, L"BUTTON", L"Start", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            200, 8, 80, 28, hWnd, (HMENU)1003, g_hInst, nullptr);

        CreateWindowEx(0, L"STATIC", L"host:port", WS_CHILD | WS_VISIBLE,
            10, 44, 80, 20, hWnd, nullptr, g_hInst, nullptr);
        g_hAddr = CreateWindowEx(WS_EX_CLIENTEDGE, L"EDIT", L"localhost:4433", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            90, 42, 190, 24, hWnd, (HMENU)1004, g_hInst, nullptr);

        g_hLog = CreateWindowEx(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
            10, 74, 460, 260, hWnd, (HMENU)1005, g_hInst, nullptr);

        g_hMsg = CreateWindowEx(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            10, 340, 380, 26, hWnd, (HMENU)1006, g_hInst, nullptr);
        g_hSend = CreateWindowEx(0, L"BUTTON", L"Send", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            400, 338, 70, 28, hWnd, (HMENU)1007, g_hInst, nullptr);

        HFONT hFont = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        for (HWND h : { g_hMode, hClient, g_hStart, g_hAddr, g_hLog, g_hMsg, g_hSend }) {
            SendMessage(h, WM_SETFONT, (WPARAM)hFont, TRUE);
        }
        SetMode(Mode::Server);
        Logf(L"QUIC P2P Chat (MsQuic) - demo");
        Logf(L"1) サーバ: Start を押して待受");
        Logf(L"2) クライアント: host:port を指定し Start → Send で送信");
        break;
    }
    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case 1001: SetMode(Mode::Server); break;
        case 1002: SetMode(Mode::Client); break;
        case 1003: OnStart(); break;
        case 1007: OnSend(); break;
        }
        break;
    case WM_SIZE: {
        RECT rc; GetClientRect(hWnd, &rc);
        int w = rc.right, h = rc.bottom;
        MoveWindow(g_hLog, 10, 74, w - 20, h - 140, TRUE);
        MoveWindow(g_hMsg, 10, h - 34, w - 100, 26, TRUE);
        MoveWindow(g_hSend, w - 80, h - 36, 70, 28, TRUE);
        break;
    }
    case WM_DESTROY:
        StopAll();
        if (g_Configuration) { MsQuic->ConfigurationClose(g_Configuration); g_Configuration = nullptr; }
        if (g_Registration) { MsQuic->RegistrationClose(g_Registration); g_Registration = nullptr; }
        if (MsQuic) { MsQuicClose(MsQuic); MsQuic = nullptr; }
        PostQuitMessage(0);
        break;
    default:
        return DefWindowProc(hWnd, msg, wParam, lParam);
    }
    return 0;
}

int APIENTRY wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int nCmdShow) {
    g_hInst = hInst;
    WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);

    WNDCLASS wc{}; wc.lpfnWndProc = WndProc; wc.hInstance = hInst; wc.lpszClassName = L"QuicP2PWnd";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    RegisterClass(&wc);

    g_hWnd = CreateWindow(wc.lpszClassName, L"QUIC P2P Chat (MsQuic minimal)", WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 520, 430, nullptr, nullptr, hInst, nullptr);
    ShowWindow(g_hWnd, nCmdShow);

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }
    WSACleanup();
    return 0;
}
