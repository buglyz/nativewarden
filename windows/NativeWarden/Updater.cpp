#include "pch.h"
#include "Updater.h"
#include "Startup.h"
#include "Words.h"

#include <bcrypt.h>
#include <fstream>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

#pragma comment(lib, "bcrypt.lib")

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Web::Http;

namespace
{
    // The update list of the latest release. Every release publishes one, signed.
    constexpr wchar_t ListAddress[] = L"https://github.com/hronro/nativewarden/releases/latest/download/update.json";
    // The public half of the Ed25519 key update lists are signed with, the same key as the macOS
    // app's SUPublicEDKey (NW_UPDATE_PUBLIC_KEY in macos/Signing.xcconfig).
    constexpr char PublicKey[] = "B78foaSXKhqnaMNHKBLAaTUTWijcbaQGhDu6t03gw8M=";
    // Where Inno Setup records this app's installation for the current user.
    constexpr wchar_t InstalledKey[] =
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{6F0B8A51-6B2B-4E0E-9C55-3D0B6E4E7F21}_is1";
    // What the installer is run with: no questions, and start the app again when done.
    constexpr wchar_t InstallerArguments[] = L"/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /RELAUNCH=1";
    constexpr auto FirstCheck = std::chrono::seconds(30);
    constexpr auto Between = std::chrono::hours(24);

#if defined(_M_ARM64)
    constexpr uint32_t Architecture = NW_ARCHITECTURE_ARM64;
#else
    constexpr uint32_t Architecture = NW_ARCHITECTURE_X64;
#endif

    nw::Updater* g_updater = nullptr;

    std::optional<std::wstring> Environment(wchar_t const* name)
    {
        wchar_t value[2048];
        auto length = GetEnvironmentVariableW(name, value, ARRAYSIZE(value));
        if (length == 0 || length >= ARRAYSIZE(value))
        {
            return std::nullopt;
        }
        return std::wstring{ value, length };
    }

    std::string Narrow(std::wstring_view wide)
    {
        if (wide.empty())
        {
            return {};
        }
        auto size = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
        std::string narrow(static_cast<size_t>(size), '\0');
        WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), narrow.data(), size, nullptr, nullptr);
        return narrow;
    }

    // Where to look for the update list. The test build can be pointed at another.
    std::wstring ListAt()
    {
#ifdef NW_STAND_INS
        if (auto list = Environment(L"NW_TEST_UPDATE_LIST"))
        {
            return *list;
        }
#endif
        return ListAddress;
    }

    std::string KeyToTrust()
    {
#ifdef NW_STAND_INS
        if (auto key = Environment(L"NW_TEST_UPDATE_KEY"))
        {
            return Narrow(*key);
        }
#endif
        return PublicKey;
    }

    // The folder this program runs from, with a trailing backslash.
    std::wstring OwnFolder()
    {
        std::wstring path(MAX_PATH, L'\0');
        auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        path.resize(length);
        auto slash = path.find_last_of(L'\\');
        return slash == std::wstring::npos ? std::wstring{} : path.substr(0, slash + 1);
    }

    // Whether this copy is the one the installer put here, which updates by running a newer
    // installer, rather than one unpacked from the zip.
    bool IsInstalled()
    {
#ifdef NW_STAND_INS
        if (Environment(L"NW_TEST_UPDATE_INSTALLED"))
        {
            return true;
        }
#endif
        wchar_t location[MAX_PATH + 2]{};
        DWORD size = sizeof(location) - sizeof(wchar_t);
        if (RegGetValueW(HKEY_CURRENT_USER, InstalledKey, L"InstallLocation", RRF_RT_REG_SZ, nullptr, location, &size) != ERROR_SUCCESS)
        {
            return false;
        }
        std::wstring installed{ location };
        if (!installed.empty() && installed.back() != L'\\')
        {
            installed += L'\\';
        }
        return CompareStringOrdinal(installed.c_str(), -1, OwnFolder().c_str(), -1, TRUE) == CSTR_EQUAL;
    }

    // The profile's folder, where the version the user skipped is kept.
    std::wstring ProfileFolder()
    {
        if (auto set = Environment(L"NW_DATA_DIR"))
        {
            return *set;
        }
        auto local = Environment(L"LOCALAPPDATA").value_or(L"");
        return local.empty() ? std::wstring{} : local + L"\\nativewarden";
    }

    std::wstring SkippedFile()
    {
        auto folder = ProfileFolder();
        return folder.empty() ? std::wstring{} : folder + L"\\update-skipped.txt";
    }

    std::wstring Skipped()
    {
        std::wifstream file{ SkippedFile() };
        std::wstring version;
        std::getline(file, version);
        return version;
    }

    HttpClient Client(std::wstring const& version)
    {
        Filters::HttpBaseProtocolFilter filter;
        // Always ask, so a cached list never hides a new release.
        filter.CacheControl().ReadBehavior(Filters::HttpCacheReadBehavior::NoCache);
        HttpClient client{ filter };
        client.DefaultRequestHeaders().UserAgent().TryParseAdd(L"NativeWarden/" + version);
        return client;
    }

    // A SHA-256 digest as 64 lowercase hex digits, as the update list has it.
    std::string Hex(uint8_t const (&digest)[32])
    {
        static constexpr char hex[] = "0123456789abcdef";
        std::string text;
        for (auto byte : digest)
        {
            text += hex[byte >> 4];
            text += hex[byte & 15];
        }
        return text;
    }

    // SHA-256 of bytes in memory; empty if hashing failed.
    std::string Sha256(uint8_t const* data, size_t length)
    {
        uint8_t digest[32]{};
        if (!BCRYPT_SUCCESS(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<uint8_t*>(data), static_cast<ULONG>(length), digest, sizeof(digest))))
        {
            return {};
        }
        return Hex(digest);
    }

    // SHA-256 of what an open file holds, read through that handle.
    std::string Sha256(HANDLE file, uint64_t& size)
    {
        BCRYPT_HASH_HANDLE hash = nullptr;
        if (!BCRYPT_SUCCESS(BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &hash, nullptr, 0, nullptr, 0, 0)))
        {
            return {};
        }
        LARGE_INTEGER start{};
        SetFilePointerEx(file, start, nullptr, FILE_BEGIN);
        std::vector<uint8_t> chunk(1 << 16);
        size = 0;
        bool ok = true;
        for (;;)
        {
            DWORD read = 0;
            if (!ReadFile(file, chunk.data(), static_cast<DWORD>(chunk.size()), &read, nullptr))
            {
                ok = false;
                break;
            }
            if (read == 0)
            {
                break;
            }
            size += read;
            ok = BCRYPT_SUCCESS(BCryptHashData(hash, chunk.data(), read, 0));
            if (!ok)
            {
                break;
            }
        }
        uint8_t digest[32]{};
        ok = ok && BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0));
        BCryptDestroyHash(hash);
        return ok ? Hex(digest) : std::string{};
    }
}

namespace nw
{
    Updater* Updater::Start(std::shared_ptr<Core> core, std::function<void()> quit)
    {
        if (g_updater || !core || IsPackage())
        {
            return g_updater;
        }
        g_updater = new Updater(std::move(core), std::move(quit));
        return g_updater;
    }

    Updater* Updater::Get()
    {
        return g_updater;
    }

    Updater::Updater(std::shared_ptr<Core> core, std::function<void()> quit) :
        m_core(std::move(core)),
        m_quit(std::move(quit)),
        m_queue(winrt::Microsoft::UI::Dispatching::DispatcherQueue::GetForCurrentThread()),
        m_installed(IsInstalled())
    {
        m_timer = m_queue.CreateTimer();
        m_timer.IsRepeating(false);
        m_timer.Tick([this](auto&&, auto&&)
        {
            // Whether to check is read each time: the setting may have changed meanwhile.
            if (m_core->Setting(NW_SETTING_UPDATE_CHECKS) != 0)
            {
                Check(false);
            }
            Schedule(std::chrono::duration_cast<std::chrono::milliseconds>(Between));
        });
        auto first = std::chrono::duration_cast<std::chrono::milliseconds>(FirstCheck);
#ifdef NW_STAND_INS
        if (auto soon = Environment(L"NW_TEST_UPDATE_FIRST_CHECK_MS"))
        {
            first = std::chrono::milliseconds{ std::stoll(*soon) };
        }
#endif
        Schedule(first);
    }

    void Updater::Schedule(std::chrono::milliseconds after)
    {
        m_timer.Stop();
        m_timer.Interval(after);
        m_timer.Start();
    }

    std::wstring Updater::Version() const
    {
        return Core::Version();
    }

    uint32_t Updater::Follow(std::function<void()> changed)
    {
        auto id = m_nextFollower++;
        m_followers.emplace(id, std::move(changed));
        return id;
    }

    void Updater::Unfollow(uint32_t following)
    {
        m_followers.erase(following);
    }

    void Updater::Changed()
    {
        // Copy first: a follower may unfollow while being told.
        auto followers = m_followers;
        for (auto& [id, changed] : followers)
        {
            changed();
        }
    }

    void Updater::Fail(std::wstring problem, bool whileChecking)
    {
        m_state.phase = UpdatePhase::Failed;
        m_state.problem = std::move(problem);
        m_state.whileChecking = whileChecking;
        // A failed check the user did not ask for is not worth a notice.
        m_state.noticed = !whileChecking;
        Changed();
    }

    void Updater::CheckNow()
    {
        Check(true);
    }

    winrt::fire_and_forget Updater::Check(bool asked)
    {
        auto phase = m_state.phase;
        if (phase == UpdatePhase::Checking || phase == UpdatePhase::Downloading || phase == UpdatePhase::Installing)
        {
            co_return;
        }
        m_state.phase = UpdatePhase::Checking;
        Changed();

        std::wstring problem;
        winrt::Windows::Storage::Streams::IBuffer list{ nullptr };
        try
        {
            list = co_await Client(Version()).GetBufferAsync(Uri{ ListAt() });
        }
        catch (winrt::hresult_error const& error)
        {
            problem = std::wstring{ error.message() };
        }
        co_await wil::resume_foreground(m_queue);
        if (!list)
        {
            if (asked)
            {
                Fail(nw::Word(L"UpdateCheckFailed", problem).c_str(), true);
            }
            else
            {
                m_state.phase = UpdatePhase::Idle;
                Changed();
            }
            co_return;
        }

        auto key = KeyToTrust();
        NwProblem why = NW_PROBLEM_NONE;
        auto read = nw_update_list_read(list.data(), list.Length(), key.c_str(), Architecture, &why);
        if (!read)
        {
            if (asked)
            {
                Fail(nw::Word(L"UpdateListUntrusted").c_str(), true);
            }
            else
            {
                m_state.phase = UpdatePhase::Idle;
                Changed();
            }
            co_return;
        }
        auto newer = nw_update_list_newer(read);
        auto version = Wide(nw_update_list_version(read));
        m_state.page = Wide(nw_update_list_page(read));
        m_url = Wide(nw_update_list_installer_url(read));
        m_size = nw_update_list_installer_size(read);
        m_sha256 = nw_update_list_installer_sha256(read);
        nw_update_list_free(read);
#ifdef NW_STAND_INS
        if (auto installer = Environment(L"NW_TEST_UPDATE_INSTALLER"))
        {
            m_url = *installer;
        }
#endif
        m_state.version = version;
        m_state.problem.clear();
        if (!newer)
        {
            m_state.phase = asked ? UpdatePhase::UpToDate : UpdatePhase::Idle;
            m_state.noticed = false;
        }
        else
        {
            m_state.phase = UpdatePhase::Available;
            // A version the user skipped is offered again only when they ask.
            m_state.noticed = asked || version != Skipped();
        }
        Changed();
    }

    void Updater::Install()
    {
        if (m_state.phase != UpdatePhase::Available && m_state.phase != UpdatePhase::Failed)
        {
            return;
        }
        if (!m_installed || m_url.empty())
        {
            OpenPage();
            return;
        }
        Download();
    }

    winrt::fire_and_forget Updater::Download()
    {
        m_state.phase = UpdatePhase::Downloading;
        m_state.progress = 0;
        m_state.noticed = true;
        Changed();

        auto expected = m_sha256;
        auto size = m_size;
        auto version = m_state.version;
        std::wstring problem;
        winrt::Windows::Storage::Streams::IBuffer bytes{ nullptr };
        try
        {
            auto response = co_await Client(Version()).GetAsync(Uri{ m_url }, HttpCompletionOption::ResponseHeadersRead);
            response.EnsureSuccessStatusCode();
            auto reading = response.Content().ReadAsBufferAsync();
            reading.Progress([this, size](auto&&, uint64_t done)
            {
                m_queue.TryEnqueue([this, size, done]
                {
                    if (m_state.phase == UpdatePhase::Downloading && size > 0)
                    {
                        m_state.progress = (std::min)(1.0, static_cast<double>(done) / static_cast<double>(size));
                        Changed();
                    }
                });
            });
            bytes = co_await reading;
        }
        catch (winrt::hresult_error const& error)
        {
            problem = std::wstring{ error.message() };
        }
        co_await wil::resume_foreground(m_queue);
        if (!bytes)
        {
            Fail(nw::Word(L"UpdateDownloadFailed", problem).c_str(), false);
            co_return;
        }
        // What arrived must be exactly what the signed list names.
        if (bytes.Length() != size || Sha256(bytes.data(), bytes.Length()) != expected)
        {
            Fail(nw::Word(L"UpdateNotGenuine").c_str(), false);
            co_return;
        }

        wchar_t temp[MAX_PATH + 1]{};
        GetTempPathW(MAX_PATH, temp);
        std::wstring folder = std::wstring{ temp } + L"NativeWarden-update";
        CreateDirectoryW(folder.c_str(), nullptr);
        auto path = folder + L"\\NativeWarden-" + version + L"-setup.exe";
        {
            auto written = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            DWORD wrote = 0;
            auto ok = written != INVALID_HANDLE_VALUE
                && WriteFile(written, bytes.data(), bytes.Length(), &wrote, nullptr)
                && wrote == bytes.Length();
            if (written != INVALID_HANDLE_VALUE)
            {
                CloseHandle(written);
            }
            if (!ok)
            {
                Fail(nw::Word(L"UpdateDownloadFailed", L"").c_str(), false);
                co_return;
            }
        }
        // Open it again so that nothing can write to it, and check what is on disk, which is
        // what will run, through that handle. It stays open until the installer has started.
        auto held = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        uint64_t onDisk = 0;
        if (held == INVALID_HANDLE_VALUE || Sha256(held, onDisk) != expected || onDisk != size)
        {
            if (held != INVALID_HANDLE_VALUE)
            {
                CloseHandle(held);
            }
            DeleteFileW(path.c_str());
            Fail(nw::Word(L"UpdateNotGenuine").c_str(), false);
            co_return;
        }

        m_state.phase = UpdatePhase::Installing;
        Changed();
        bool started = false;
#ifdef NW_STAND_INS
        // The test build says what it would run instead of running it.
        if (auto record = Environment(L"NW_TEST_UPDATE_RAN"))
        {
            std::wofstream file{ *record };
            file << path << L'\n' << InstallerArguments << L'\n';
            started = true;
        }
#endif
        if (!started)
        {
            std::wstring command = L"\"" + path + L"\" " + InstallerArguments;
            STARTUPINFOW startup{ sizeof(startup) };
            PROCESS_INFORMATION process{};
            started = CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &process);
            if (started)
            {
                CloseHandle(process.hThread);
                CloseHandle(process.hProcess);
            }
        }
        CloseHandle(held);
        if (!started)
        {
            Fail(nw::Word(L"UpdateDownloadFailed", L"").c_str(), false);
            co_return;
        }
        // The installer waits for this copy to end before replacing it.
        m_quit();
    }

    void Updater::OpenPage() const
    {
        if (!m_state.page.empty())
        {
            winrt::Windows::System::Launcher::LaunchUriAsync(Uri{ m_state.page });
        }
    }

    void Updater::Later()
    {
        m_state.noticed = false;
        Changed();
    }

    void Updater::Skip()
    {
        auto file = SkippedFile();
        if (!file.empty() && !m_state.version.empty())
        {
            CreateDirectoryW(ProfileFolder().c_str(), nullptr);
            std::wofstream out{ file };
            out << m_state.version << L'\n';
        }
        Later();
    }
}
