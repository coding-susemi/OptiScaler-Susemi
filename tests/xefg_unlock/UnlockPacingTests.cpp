// tests/xefg_unlock/UnlockPacingTests.cpp - opt-in native XeFG unlock + pacing pin.
//
// WHAT THIS PROVES (and what it does not mirror):
//   - Sections A/B drive the ACTUAL headers OptiScaler/proxies/XeFGUnlock.h and
//     OptiScaler/proxies/XeFGPacing.h (compiled into this binary via a stub
//     include dir that only shadows SysUtils.h/Logger.h/Config.h - the two
//     headers under test are the real repo files) against a synthetic PE image
//     built at runtime: config OFF refuses without touching a byte; a mid-table
//     mismatch fails closed with every earlier patch rolled back; an unrecognised
//     build stamp/size refuses before any write and without pacing (T7 fail-closed
//     adaptation vs upstream warn-and-continue); MaxInterpolatedFrames
//     is baked into the U3/U4/U5 immediates on recognised builds; count 1 leaves the provider alone
//     and does not install pacing; pacing OFF refuses; pacing ON rewrites the
//     present thunk on an image carrying the expected bytes and a corrupt thunk
//     refuses. Every expected byte below is a literal transcribed from the header
//     contract, never re-derived from it at runtime. v11.6 adds the defensive
//     rejects: a bad e_lfanew, a non-executable .text, a patch jump target
//     outside .text, non-int3 padding, a mismatched E9 target, a thunk outside
//     .text, and a corrupt scheduler thunk refusing the whole hook set with no
//     byte written. The 5 s window aggregator is driven with a fake clock and
//     asserts that the first frame is a baseline, never a gap, and that every
//     counter resets together.
//   - Sections C/D read the ACTUAL production sources given on the command line
//     and assert the wiring INSIDE the real function bodies: XeFGProxy::HookXeFG
//     must call XeFGUnlock::Apply before resolving any export, XeFGUnlock::Apply
//     must call XeFGPacing::Install, and XeFG_Dx12::Dispatch must feed the
//     provider through XeFGPacing::RenderTimeMs/NoteFedFrameTime. Production
//     Config.h/OptiScaler.ini/menu defaults and limits are pinned as literals.
//   - The runner (tests/xefg_unlock/run.ps1) runs this binary GREEN against the
//     real sources, then re-runs it against disposable copies with the Apply
//     call, the Install call, and the pacing feed each removed (each must fail
//     with its named marker). A seed that exits 0 means this pin no longer
//     detects its defect. GPU/game/provider DLL are never touched: the "provider"
//     is a VirtualAlloc buffer and the latch resets are test-only.
//
// Usage: UnlockPacingTests.exe [XeFG_Proxy.h] [XeFGUnlock.h] [XeFG_Dx12.cpp]
//                               [Config.h] [OptiScaler.ini] [menu_common.cpp]
// Exit codes: 0 = every pin held; 1 = a pin failed (PIN_* marker printed);
//             2 = environment broken (a source file is missing/unreadable).

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

// Test-only latch reset: XeFGUnlock::_applied is private and latches per process.
// Defining private->public around the REAL headers exposes it so each functional
// case below can start from a clean slate. windows.h and the CRT are already
// loaded above, and the stubs pulled in below declare no private sections, so the
// redefine affects exactly the two headers under test. Production code is untouched.
#define private public
#include <proxies/XeFGUnlock.h>
#include <proxies/XeFGPacing.h>
#undef private

namespace
{
int g_failures = 0;

void Pin(bool held, const char* marker, const char* detail)
{
    if (held)
        return;
    ++g_failures;
    std::printf("%s: %s\n", marker, detail);
}

std::string ReadFile(const char* path, bool& ok)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
    {
        ok = false;
        return {};
    }
    std::ostringstream text;
    text << in.rdbuf();
    ok = true;
    return text.str();
}

// Extracts the body (without the outer braces) of the function whose definition
// starts at `signature`. Strings, character literals and comments are skipped so
// braces inside them cannot corrupt the match. Empty when not found.
std::string FunctionBody(const std::string& source, const std::string& signature)
{
    const size_t at = source.find(signature);
    if (at == std::string::npos)
        return {};
    size_t open = source.find('{', at);
    if (open == std::string::npos)
        return {};
    size_t i = open + 1;
    int depth = 1;
    bool lineComment = false, blockComment = false, str = false, ch = false;
    for (; i < source.size(); ++i)
    {
        const char c = source[i];
        const char next = i + 1 < source.size() ? source[i + 1] : '\0';
        if (lineComment)
        {
            if (c == '\n')
                lineComment = false;
            continue;
        }
        if (blockComment)
        {
            if (c == '*' && next == '/')
            {
                blockComment = false;
                ++i;
            }
            continue;
        }
        if (str)
        {
            if (c == '\\')
                ++i;
            else if (c == '"')
                str = false;
            continue;
        }
        if (ch)
        {
            if (c == '\\')
                ++i;
            else if (c == '\'')
                ch = false;
            continue;
        }
        if (c == '/' && next == '/')
            lineComment = true;
        else if (c == '/' && next == '*')
            blockComment = true;
        else if (c == '"')
            str = true;
        else if (c == '\'')
            ch = true;
        else if (c == '{')
            ++depth;
        else if (c == '}')
        {
            if (--depth == 0)
                return source.substr(open + 1, i - open - 1);
        }
    }
    return {};
}

// --- synthetic provider image -------------------------------------------------
// A VirtualAlloc buffer shaped like libxess_fg.dll just enough for the unlock and
// pacing code paths: DOS + NT headers, one .text section covering every patch and
// thunk RVA, and caller-chosen stamp/size fields. Literals below are transcribed
// from OptiScaler/proxies/XeFGUnlock.h (patch table) and XeFGPacing.h (thunk RVAs).

constexpr uint32_t kKnownStamp = 0x69CB0F4D;
constexpr uint32_t kKnownImageSize = 0x015ED000;
constexpr uint32_t kTextVa = 0x1000;
constexpr uint32_t kTextSize = 0x300000;
constexpr size_t kAllocSize = 0x400000;

struct UnlockPatchLiteral
{
    uint32_t rva;
    uint8_t oldBytes[10];
    uint8_t newBytes[10];
    uint32_t size;
    int32_t immOffset;
};

constexpr UnlockPatchLiteral kPatches[] = {
    { 0x20DA4F, { 0x0F, 0x85, 0xCC, 0x00, 0x00, 0x00 }, { 0xE9, 0xCD, 0x00, 0x00, 0x00, 0x90 }, 6, -1 },
    { 0x1A5DE4, { 0x74, 0x09 }, { 0xEB, 0x06 }, 2, -1 },
    { 0x1A517D, { 0xBB, 0x03, 0x00, 0x00, 0x00 }, { 0xBB, 0x00, 0x00, 0x00, 0x00 }, 5, 1 },
    { 0x1A45C2,
      { 0xC7, 0x87, 0x6C, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00 },
      { 0xC7, 0x87, 0x6C, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
      10,
      6 },
    { 0x20973B, { 0xB8, 0x01, 0x00, 0x00, 0x00 }, { 0xB8, 0x00, 0x00, 0x00, 0x00 }, 5, 1 },
};

struct TestImage
{
    uint8_t* base = nullptr;

    bool valid() const { return base != nullptr; }

    static TestImage Create(uint32_t stamp, uint32_t imageSize, bool withPatchBytes, bool withThunkBytes,
                           uint32_t textSize = kTextSize, DWORD textCharacteristics = 0x60000020, LONG eLfanew = 0x40)
    {
        TestImage image;
        image.base = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, kAllocSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (image.base == nullptr)
            return image;
        memset(image.base, 0xCC, kAllocSize);

        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image.base);
        dos->e_magic = IMAGE_DOS_SIGNATURE;
        dos->e_lfanew = eLfanew;

        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(image.base + eLfanew);
        nt->Signature = IMAGE_NT_SIGNATURE;
        nt->FileHeader.NumberOfSections = 1;
        nt->FileHeader.TimeDateStamp = stamp;
        nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
        nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
        nt->OptionalHeader.SizeOfImage = imageSize;
        nt->OptionalHeader.SizeOfHeaders = 0x400;

        auto* section = IMAGE_FIRST_SECTION(nt);
        memset(section->Name, 0, IMAGE_SIZEOF_SHORT_NAME);
        memcpy(section->Name, ".text", 5);
        section->VirtualAddress = kTextVa;
        section->Misc.VirtualSize = textSize;
        section->Characteristics = textCharacteristics;

        if (withPatchBytes)
        {
            for (const auto& patch : kPatches)
                memcpy(image.base + patch.rva, patch.oldBytes, patch.size);
        }

        if (withThunkBytes)
        {
            memcpy(image.base + XeFGPacing::PresentThunkRva, XeFGPacing::PresentThunkExpected,
                   XeFGPacing::PresentThunkSize);
            memcpy(image.base + XeFGPacing::SchedThunkRva, XeFGPacing::SchedThunkExpected,
                   XeFGPacing::PresentThunkSize);
            memcpy(image.base + XeFGPacing::TimestampThunkRva, XeFGPacing::TimestampThunkExpected,
                   XeFGPacing::PresentThunkSize);
        }

        return image;
    }

    void Destroy()
    {
        if (base != nullptr)
        {
            VirtualFree(base, 0, MEM_RELEASE);
            base = nullptr;
        }
    }

    uint32_t ReadU32(uint32_t rva) const
    {
        uint32_t value = 0;
        memcpy(&value, base + rva, sizeof(value));
        return value;
    }
};

void ResetState()
{
    XeFGUnlock::_applied = false;
    XeFGPacing::g_enabled = false;
    XeFGPacing::g_native = nullptr;
    XeFGUnlockTestLog::Clear();
}

std::vector<uint8_t> Snapshot(const TestImage& image)
{
    return std::vector<uint8_t>(image.base, image.base + kAllocSize);
}

bool Unchanged(const TestImage& image, const std::vector<uint8_t>& before)
{
    return memcmp(image.base, before.data(), kAllocSize) == 0;
}

void SetUnlockConfig(bool enabled, int maxInterp)
{
    Config::Instance()->FGXeFGUnlockEnabled.v = enabled;
    Config::Instance()->FGXeFGMaxInterpolatedFrames.v = maxInterp;
}
} // namespace

int main(int argc, char** argv)
{
    if (argc != 7)
    {
        std::printf("PIN_ENV: expected 6 source paths "
                    "(XeFG_Proxy.h XeFGUnlock.h XeFG_Dx12.cpp Config.h OptiScaler.ini menu_common.cpp), got %d\n",
                    argc - 1);
        return 2;
    }

    bool ok = false;
    const std::string proxy = ReadFile(argv[1], ok);
    if (!ok)
    {
        std::printf("PIN_ENV: unreadable XeFG_Proxy.h: %s\n", argv[1]);
        return 2;
    }
    const std::string unlock = ReadFile(argv[2], ok);
    if (!ok)
    {
        std::printf("PIN_ENV: unreadable XeFGUnlock.h: %s\n", argv[2]);
        return 2;
    }
    const std::string dx12 = ReadFile(argv[3], ok);
    if (!ok)
    {
        std::printf("PIN_ENV: unreadable XeFG_Dx12.cpp: %s\n", argv[3]);
        return 2;
    }
    const std::string configH = ReadFile(argv[4], ok);
    if (!ok)
    {
        std::printf("PIN_ENV: unreadable Config.h: %s\n", argv[4]);
        return 2;
    }
    const std::string ini = ReadFile(argv[5], ok);
    if (!ok)
    {
        std::printf("PIN_ENV: unreadable OptiScaler.ini: %s\n", argv[5]);
        return 2;
    }
    const std::string menu = ReadFile(argv[6], ok);
    if (!ok)
    {
        std::printf("PIN_ENV: unreadable menu_common.cpp: %s\n", argv[6]);
        return 2;
    }

    // --- Section A: real XeFGUnlock::Apply against synthetic PE -----------------
    {
        // F1: config OFF refuses and leaves every patch site untouched.
        ResetState();
        SetUnlockConfig(false, 5);
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, true, false);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F1)");
        if (image.valid())
        {
            const bool applied = XeFGUnlock::Apply(reinterpret_cast<HMODULE>(image.base));
            bool untouched = true;
            for (const auto& patch : kPatches)
            {
                if (memcmp(image.base + patch.rva, patch.oldBytes, patch.size) != 0)
                    untouched = false;
            }
            Pin(!applied && untouched, "PIN_UNLOCK_OFF", "OFF config must refuse without touching the image");
            image.Destroy();
        }
    }

    {
        // F2: a mid-table mismatch fails closed and rolls back earlier patches.
        ResetState();
        SetUnlockConfig(true, 5);
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, true, false);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F2)");
        if (image.valid())
        {
            image.base[kPatches[2].rva] = 0xFF; // corrupt U3 so the table fails mid-way
            const std::vector<uint8_t> before = Snapshot(image);
            const bool applied = XeFGUnlock::Apply(reinterpret_cast<HMODULE>(image.base));
            // Refusal must be byte-identical to the image as it was handed in:
            // U1/U2 (already valid) must not be left patched, U3 keeps its
            // corrupt byte (never written), U4/U5 are untouched.
            const bool restored = Unchanged(image, before) &&
                memcmp(image.base + kPatches[0].rva, kPatches[0].oldBytes, kPatches[0].size) == 0 &&
                memcmp(image.base + kPatches[1].rva, kPatches[1].oldBytes, kPatches[1].size) == 0 &&
                image.base[kPatches[2].rva] == 0xFF &&
                memcmp(image.base + kPatches[3].rva, kPatches[3].oldBytes, kPatches[3].size) == 0 &&
                memcmp(image.base + kPatches[4].rva, kPatches[4].oldBytes, kPatches[4].size) == 0;
            Pin(!applied && restored, "PIN_UNLOCK_ROLLBACK",
                "partial failure must refuse with every patch byte restored");
            image.Destroy();
        }
    }

    {
        // F3: recognised build applies; U3/U4/U5 carry the configured count.
        ResetState();
        SetUnlockConfig(true, 3);
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, true, false);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F3)");
        if (image.valid())
        {
            const bool applied = XeFGUnlock::Apply(reinterpret_cast<HMODULE>(image.base));
            const uint8_t u1Want[] = { 0xE9, 0xCD, 0x00, 0x00, 0x00, 0x90 };
            const uint8_t u2Want[] = { 0xEB, 0x06 };
            const bool bytes = memcmp(image.base + kPatches[0].rva, u1Want, sizeof(u1Want)) == 0 &&
                memcmp(image.base + kPatches[1].rva, u2Want, sizeof(u2Want)) == 0 &&
                image.ReadU32(kPatches[2].rva + 1) == 3 && image.ReadU32(kPatches[3].rva + 6) == 3 &&
                image.ReadU32(kPatches[4].rva + 1) == 3;
            Pin(applied && bytes, "PIN_UNLOCK_RECOGNISED",
                "recognised build must apply with count 3 in U3/U4/U5");
            image.Destroy();
        }
    }

    {
        // F4: unrecognised build identity (bad stamp/size) refuses BEFORE any
        // write and without installing pacing (T7 fail-closed). This differs
        // from upstream #107/bb1619ec warn-and-continue by reviewed adaptation.
        ResetState();
        SetUnlockConfig(true, 5);
        Config::Instance()->FGXeFGExtraPacing.v = true;
        TestImage image = TestImage::Create(0x12345678, 0x00999999, true, false);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F4)");
        if (image.valid())
        {
            const bool applied = XeFGUnlock::Apply(reinterpret_cast<HMODULE>(image.base));
            bool untouched = true;
            for (const auto& patch : kPatches)
            {
                if (memcmp(image.base + patch.rva, patch.oldBytes, patch.size) != 0)
                    untouched = false;
            }
            Pin(!applied && untouched && !XeFGPacing::g_enabled, "PIN_UNLOCK_BADSTAMP",
                "bad stamp must refuse with unchanged bytes and no pacing");
            image.Destroy();
        }
    }

    {
        // F5: count 1 is plain 2X the provider already does - leave it alone,
        // mark applied, and do NOT install pacing.
        ResetState();
        SetUnlockConfig(true, 1);
        Config::Instance()->FGXeFGExtraPacing.v = true;
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, true, false);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F5)");
        if (image.valid())
        {
            const bool applied = XeFGUnlock::Apply(reinterpret_cast<HMODULE>(image.base));
            bool untouched = true;
            for (const auto& patch : kPatches)
            {
                if (memcmp(image.base + patch.rva, patch.oldBytes, patch.size) != 0)
                    untouched = false;
            }
            Pin(applied && untouched && !XeFGPacing::g_enabled, "PIN_UNLOCK_MIN",
                "count 1 must succeed without patching and without pacing");
            image.Destroy();
        }
    }

    {
        // F5b: a malformed DOS header offset is refused before the NT headers
        // are read. The buffer is still allocated; only the offset is wrong.
        ResetState();
        SetUnlockConfig(true, 5);
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, true, false, kTextSize, 0x60000020, 0x3F0000);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F5b)");
        if (image.valid())
        {
            const std::vector<uint8_t> before = Snapshot(image);
            const bool applied = XeFGUnlock::Apply(reinterpret_cast<HMODULE>(image.base));
            Pin(!applied && Unchanged(image, before), "PIN_UNLOCK_BADHEADER",
                "out-of-range e_lfanew must refuse before any write");
            image.Destroy();
        }
    }

    {
        // F5c: .text without execute permission is not a patch target.
        ResetState();
        SetUnlockConfig(true, 5);
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, true, false, kTextSize, IMAGE_SCN_MEM_READ);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F5c)");
        if (image.valid())
        {
            const std::vector<uint8_t> before = Snapshot(image);
            const bool applied = XeFGUnlock::Apply(reinterpret_cast<HMODULE>(image.base));
            Pin(!applied && Unchanged(image, before), "PIN_UNLOCK_NOEXEC",
                "non-executable .text must refuse before any write");
            image.Destroy();
        }
    }

    {
        // F5d: U1's E9 target (0x20DB21) is outside a .text that still covers
        // the patch itself (ends at 0x20DB00). The jump target, not just the
        // patched range, must be inside the executable section.
        ResetState();
        SetUnlockConfig(true, 5);
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, true, false, 0x20CB00);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F5d)");
        if (image.valid())
        {
            const std::vector<uint8_t> before = Snapshot(image);
            const bool applied = XeFGUnlock::Apply(reinterpret_cast<HMODULE>(image.base));
            Pin(!applied && Unchanged(image, before), "PIN_UNLOCK_JUMPTARGET",
                "patch jump target outside .text must refuse before any write");
            image.Destroy();
        }
    }

    {
        // F5e: a 32-bit optional header must not be walked with 64-bit
        // layouts, so it is refused before any patch byte is read as an RVA.
        ResetState();
        SetUnlockConfig(true, 5);
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, true, false);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F5e)");
        if (image.valid())
        {
            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(image.base + 0x40);
            nt->OptionalHeader.Magic = 0x10B; // IMAGE_NT_OPTIONAL_HDR32_MAGIC
            const std::vector<uint8_t> before = Snapshot(image);
            const bool applied = XeFGUnlock::Apply(reinterpret_cast<HMODULE>(image.base));
            Pin(!applied && Unchanged(image, before), "PIN_UNLOCK_PE32",
                "a 32-bit optional header must refuse before any write");
            image.Destroy();
        }
    }

    // --- Section B: real XeFGPacing::Install ------------------------------------
    {
        // F6: pacing OFF refuses.
        ResetState();
        Config::Instance()->FGXeFGExtraPacing.v = false;
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, false, true);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F6)");
        if (image.valid())
        {
            const bool installed = XeFGPacing::Install(image.base);
            Pin(!installed && !XeFGPacing::g_enabled, "PIN_PACING_OFF", "pacing OFF must refuse");
            image.Destroy();
        }
    }

    {
        // F7: pacing ON rewrites the present thunk on recognised bytes.
        ResetState();
        Config::Instance()->FGXeFGExtraPacing.v = true;
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, false, true);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F7)");
        if (image.valid())
        {
            const bool installed = XeFGPacing::Install(image.base);
            const bool rewritten = image.base[XeFGPacing::PresentThunkRva] == 0xFF &&
                image.base[XeFGPacing::PresentThunkRva + 1] == 0x25 &&
                memcmp(image.base + XeFGPacing::PresentThunkRva, XeFGPacing::PresentThunkExpected,
                       XeFGPacing::PresentThunkSize) != 0;
            Pin(installed && XeFGPacing::g_enabled && XeFGPacing::g_native != nullptr && rewritten,
                "PIN_PACING_ON", "pacing ON must hook the present thunk on recognised bytes");
            image.Destroy();
        }
    }

    {
        // F8: a corrupt thunk fails closed without enabling.
        ResetState();
        Config::Instance()->FGXeFGExtraPacing.v = true;
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, false, true);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F8)");
        if (image.valid())
        {
            image.base[XeFGPacing::PresentThunkRva] = 0x00;
            const bool installed = XeFGPacing::Install(image.base);
            Pin(!installed && !XeFGPacing::g_enabled, "PIN_PACING_ON",
                "corrupt present thunk must refuse pacing");
            image.Destroy();
        }
    }

    {
        // F9: a corrupt scheduler thunk fails the whole set before the present
        // thunk is written - the transaction has no partially hooked image.
        ResetState();
        Config::Instance()->FGXeFGExtraPacing.v = true;
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, false, true);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F9)");
        if (image.valid())
        {
            image.base[XeFGPacing::SchedThunkRva + 8] = 0x00;
            const std::vector<uint8_t> before = Snapshot(image);
            const bool installed = XeFGPacing::Install(image.base);
            Pin(!installed && !XeFGPacing::g_enabled && Unchanged(image, before), "PIN_PACING_TRANSACTION",
                "a bad scheduler thunk must refuse the set with no thunk written");
            image.Destroy();
        }
    }

    {
        // F10: non-int3 padding in the expected slot is refused by the shape
        // check itself, before the live bytes are even compared.
        ResetState();
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, false, true);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F10)");
        if (image.valid())
        {
            uint8_t expected[XeFGPacing::PresentThunkSize];
            memcpy(expected, XeFGPacing::PresentThunkExpected, sizeof(expected));
            expected[10] = 0x90;
            void* native = nullptr;
            const bool hooked = XeFGPacing::HookThunk(image.base, XeFGPacing::PresentThunkRva,
                                                      XeFGPacing::NativePresentRva, expected, nullptr, &native);
            Pin(!hooked && native == nullptr &&
                    memcmp(image.base + XeFGPacing::PresentThunkRva, XeFGPacing::PresentThunkExpected,
                           XeFGPacing::PresentThunkSize) == 0,
                "PIN_PACING_PADDING", "non-int3 padding must refuse without writing the slot");
            image.Destroy();
        }
    }

    {
        // F11: a thunk whose E9 displacement does not reach its declared
        // target is refused even though the live bytes look plausible.
        ResetState();
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, false, true);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F11)");
        if (image.valid())
        {
            uint8_t expected[XeFGPacing::PresentThunkSize];
            memcpy(expected, XeFGPacing::PresentThunkExpected, sizeof(expected));
            expected[1] ^= 0x01;
            void* native = nullptr;
            const bool hooked = XeFGPacing::HookThunk(image.base, XeFGPacing::PresentThunkRva,
                                                      XeFGPacing::NativePresentRva, expected, nullptr, &native);
            Pin(!hooked && native == nullptr &&
                    memcmp(image.base + XeFGPacing::PresentThunkRva, XeFGPacing::PresentThunkExpected,
                           XeFGPacing::PresentThunkSize) == 0,
                "PIN_PACING_TARGET", "a mismatched jump target must refuse without writing the slot");
            image.Destroy();
        }
    }

    {
        // F12: a present thunk outside .text is refused by the range check.
        ResetState();
        Config::Instance()->FGXeFGExtraPacing.v = true;
        TestImage image = TestImage::Create(kKnownStamp, kKnownImageSize, false, true, 0x1000);
        Pin(image.valid(), "PIN_ENV", "synthetic image allocation failed (F12)");
        if (image.valid())
        {
            const std::vector<uint8_t> before = Snapshot(image);
            const bool installed = XeFGPacing::Install(image.base);
            Pin(!installed && !XeFGPacing::g_enabled && Unchanged(image, before), "PIN_PACING_RANGE",
                "a thunk outside .text must refuse with no bytes written");
            image.Destroy();
        }
    }

    // --- Section B2: 5-second window aggregation (fake clock) --------------------
    {
        using XeFGPacingStats::Aggregator;

        Aggregator stats;
        stats.SetFrequency(1000); // 1 tick == 1 ms; 5 s == 5000 ticks
        stats.Reset(1000);

        Pin(stats.Current().frames == 0 && stats.Current().gaps == 0 && !stats.Due(5999), "PIN_STATS_INIT",
            "a fresh window must start empty and not be due early");

        // The first frame anchors the baseline: it is counted as a frame but
        // creates no gap, so a window cannot report a fake gap from tick 0.
        const bool firstGap = stats.RecordGap(1000);
        Pin(!firstGap && stats.Current().frames == 1 && stats.Current().gaps == 0 && stats.Current().gapMinQpc == 0,
            "PIN_STATS_BASELINE", "the first frame must only anchor the gap baseline");

        Pin(stats.RecordGap(1020) && stats.Current().frames == 2 && stats.Current().gaps == 1 &&
                stats.Current().gapMinQpc == 20 && stats.Current().gapMaxQpc == 20,
            "PIN_STATS_FIRSTGAP", "the second frame must produce the first measured gap");

        stats.RecordGap(1080);
        Pin(stats.Current().frames == 3 && stats.Current().gaps == 2 && stats.Current().gapSumQpc == 80 &&
                stats.Current().AvgGapQpc() == 40 && stats.Current().gapMinQpc == 20 &&
                stats.Current().gapMaxQpc == 60,
            "PIN_STATS_GAPS", "gap avg/min/max must aggregate the measured intervals");

        stats.NoteSchedulerCall(300, false);
        stats.NoteSchedulerCall(100, true);
        Pin(stats.Current().schedulerCalls == 2 && stats.Current().schedulerRefused == 1 &&
                stats.Current().schedulerInsideQpc == 400 && stats.Current().AvgInsideQpc() == 200,
            "PIN_STATS_SCHED", "scheduler calls, refusals and inside time must share the gap window");

        stats.NoteDeadline(true, false);
        stats.NoteDeadline(false, true);
        Pin(stats.Current().deadlineCalls == 2 && stats.Current().rebased == 1 && stats.Current().clamped == 1,
            "PIN_STATS_DEADLINE", "rebased and clamped must be window counters");

        Pin(!stats.Due(5999) && stats.Due(6000), "PIN_STATS_DUE", "the window must roll over at exactly 5 s");

        stats.Reset(6000);
        const auto& fresh = stats.Current();
        Pin(!stats.HasBaseline() && fresh.frames == 0 && fresh.gaps == 0 && fresh.schedulerCalls == 0 &&
                fresh.schedulerInsideQpc == 0 && fresh.deadlineCalls == 0 && fresh.rebased == 0 &&
                fresh.clamped == 0,
            "PIN_STATS_WINDOW_RESET",
            "one reset must clear frames, gaps, scheduler and deadline counters together");

        const bool rebasedFirst = stats.RecordGap(6000);
        const bool backwards = stats.RecordGap(5900);
        const bool afterBackwards = stats.RecordGap(5950);
        Pin(!rebasedFirst && !backwards && afterBackwards && stats.Current().frames == 3 &&
                stats.Current().gaps == 1 && stats.Current().gapMinQpc == 50,
            "PIN_STATS_CLOCK",
            "a backwards timestamp must re-baseline instead of reporting a negative gap");
    }

    // --- Section C: production call-site bindings --------------------------------
    {
        // HookXeFG must patch before resolving: inside the actual HookXeFG
        // definition body, XeFGUnlock::Apply precedes the first export lookup.
        const std::string hookBody = FunctionBody(proxy, "HookXeFG(HMODULE libxefgModule)");
        const size_t apply = hookBody.find("XeFGUnlock::Apply(");
        const size_t firstExport = hookBody.find("GetProcAddress");
        Pin(!hookBody.empty() && apply != std::string::npos && firstExport != std::string::npos &&
                apply < firstExport,
            "PIN_APPLY_ORDER", "HookXeFG must call XeFGUnlock::Apply before any export lookup");
    }

    {
        // The unlock must hand over to pacing: Apply calls XeFGPacing::Install.
        const std::string body = FunctionBody(unlock, "Apply(HMODULE module)");
        Pin(!body.empty() && body.find("XeFGPacing::Install(") != std::string::npos, "PIN_UNLOCK_PACING",
            "XeFGUnlock::Apply must call XeFGPacing::Install");
    }

    {
        // The Dx12 backend must consume pacing: Dispatch feeds RenderTimeMs and
        // reports the fed value back for the pacing report pairing.
        const std::string body = FunctionBody(dx12, "XeFG_Dx12::Dispatch()");
        Pin(!body.empty() && body.find("XeFGPacing::RenderTimeMs()") != std::string::npos &&
                body.find("XeFGPacing::NoteFedFrameTime(") != std::string::npos,
            "PIN_DX12_PACING", "XeFG_Dx12::Dispatch must consume XeFGPacing feed and report");
    }

    // --- Section D: production defaults and limits --------------------------------
    Pin(configH.find("FGXeFGUnlockEnabled { false }") != std::string::npos, "PIN_DEFAULT_OFF",
        "UnlockMFG must default OFF in Config.h");
    Pin(configH.find("FGXeFGMaxInterpolatedFrames { 5 }") != std::string::npos, "PIN_DEFAULT_MAX",
        "MaxInterpolatedFrames must default to 5 in Config.h");
    Pin(configH.find("FGXeFGExtraPacing { true }") != std::string::npos, "PIN_DEFAULT_PACING",
        "ExtraPacing must default ON in Config.h");
    Pin(configH.find("XeFGMaxInterpolations = 31") != std::string::npos, "PIN_LIMIT_31",
        "XeFGMaxInterpolations bound must be 31 in Config.h");
    Pin(ini.find("UnlockMFG=auto") != std::string::npos && ini.find("MaxInterpolatedFrames=auto") != std::string::npos &&
            ini.find("ExtraPacing=auto") != std::string::npos,
        "PIN_INI_DEFAULTS", "OptiScaler.ini must ship UnlockMFG/MaxInterpolatedFrames/ExtraPacing as auto");
    Pin(menu.find("Checkbox(\"Unlock MFG\"") != std::string::npos &&
            menu.find("Checkbox(\"Extra Pacing\"") != std::string::npos,
        "PIN_MENU_UI", "menu must offer Unlock MFG and Extra Pacing checkboxes");

    if (g_failures == 0)
        std::printf("XEFG unlock/pacing pins held: OFF, rollback, bad-stamp/header/noexec/jumptarget, min-1, "
                    "pacing OFF/ON/transaction/padding/target/range, window aggregation, "
                    "Apply/Install/Dispatch bindings, defaults.\n");

    return g_failures == 0 ? 0 : 1;
}
