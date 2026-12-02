#pragma once

// Unlocks multi frame generation in Intel's libxess_fg.dll.
//
// Intel gates MFG behind "am I the igxess_fg.dll build?" rather than behind an
// actual hardware capability query, so the whole thing comes down to five
// byte-level patches in the provider's own code:
//
//   U1  0x20DA4F   jne -> jmp    the per-frame frame count resolver no longer
//                                falls back to 2X with "XeLL version x.y.z is
//                                too old to support multi-frame generation"
//   U2  0x1A5DE4   je  -> jmp    Settings::mfgAllowed() always returns true, so
//                                the init path stops downgrading model 17/18
//   U3  0x1A517D   mov ebx,3 -> mov ebx,N
//                                raises the default interpolation ceiling
//   U4  0x1A45C2   mov dword [rdi+0x16c], 1 -> mov dword [rdi+0x16c], N
//                                when the provider decides MFG is unavailable
//                                it pins the override to a single interpolated
//                                frame; pin it to the configured count instead
//   U5  0x20973B   mov eax,1 -> mov eax,N
//                                xefgSwapChainGetProperties reports
//                                maxSupportedInterpolations = 1 whenever the
//                                XeLL version is unknown or older than
//                                1.3.0. OptiScaler hides its MFG combo box
//                                entirely for a reported value of 1, so this
//                                is the one that makes the combo appear.
//
// Unlocking the count is not enough on its own. Above 2X the provider hands
// every generated frame of a burst to the swapchain back to back and only paces
// the burst as a whole, which shows up as the frames arriving bunched up and out
// of order - so the present thunk at 0x25C0 is additionally redirected to pace
// each generated frame individually. See XeFGPacing.h; it is a separate patch
// with its own XeFG\ExtraPacing switch and does not touch the five above.
//
// The dll on disk is never modified: we patch the already mapped image, verify
// every write by read-back, and roll the whole set back if any single step
// fails. A failed unlock is not fatal - the provider just behaves as it always
// did.
//
// T9 adaptation (reviewed upstream main T7): an unrecognised provider build
// identity refuses BEFORE any byte is written and before pacing is installed
// (fail-closed). The per-byte expected-bytes checks below remain as defence in
// depth for recognised-identity images.
//
// v11.6 hardening: every enabled patch is validated as a whole before the
// first write - .text boundary, replacement size, immediate offset, E9 jump
// target, and no overlap with another patch - and a rollback now verifies the
// restored bytes instead of assuming the write took.

#include "SysUtils.h"
#include "Logger.h"
#include "Config.h"
#include "PeGuard.h"
#include "XeFGPacing.h"

class XeFGUnlock
{
  public:
    static bool Applied() { return _applied; }

    // Returns true when every patch was applied. Safe to call more than once.
    static bool Apply(HMODULE module)
    {
        if (_applied)
            return true;

        if (module == nullptr)
            return false;

        if (!Config::Instance()->FGXeFGUnlockEnabled.value_or_default())
        {
            LOG_INFO("XeFG unlock: disabled by config (XeFG\\UnlockMFG)");
            return false;
        }

        auto* base = reinterpret_cast<uint8_t*>(module);
        auto* nt = PeGuard::Headers(base);

        if (nt == nullptr || PeGuard::FindSection(base, ".text", IMAGE_SCN_MEM_EXECUTE) == nullptr)
        {
            LOG_WARN("XeFG unlock: provider has no usable PE32+ headers with an executable .text, skipping");
            return false;
        }

        // Fail-closed identity gate (T9, matches reviewed upstream main T7):
        // refuse before any write and before pacing install. An unknown build
        // may have moved every patch offset, so per-byte checks alone are not
        // sufficient consent to patch.
        if (nt->FileHeader.TimeDateStamp != KnownBuildStamp || nt->OptionalHeader.SizeOfImage != KnownSizeOfImage)
        {
            LOG_WARN("XeFG unlock: unrecognised provider build {:#010x}/{:#x}, refusing to patch",
                     nt->FileHeader.TimeDateStamp, nt->OptionalHeader.SizeOfImage);
            return false;
        }

        LOG_INFO("XeFG unlock: recognised provider build {:#010x}", KnownBuildStamp);

        int32_t maxInterp = Config::Instance()->FGXeFGMaxInterpolatedFrames.value_or_default();

        if (maxInterp < 1 || maxInterp > MaxReportedInterpolations)
            maxInterp = MaxReportedInterpolations;

        // A reported count of 1 is plain 2X, which is what the unpatched
        // provider already does - so at that setting we leave it alone.
        const bool unlock = maxInterp > 1;

        static const uint8_t u1Old[] = { 0x0F, 0x85, 0xCC, 0x00, 0x00, 0x00 };
        static const uint8_t u1New[] = { 0xE9, 0xCD, 0x00, 0x00, 0x00, 0x90 };

        static const uint8_t u2Old[] = { 0x74, 0x09 };
        static const uint8_t u2New[] = { 0xEB, 0x06 };

        static const uint8_t u3Old[] = { 0xBB, 0x03, 0x00, 0x00, 0x00 };
        static const uint8_t u3New[] = { 0xBB, 0x00, 0x00, 0x00, 0x00 };

        static const uint8_t u4Old[] = { 0xC7, 0x87, 0x6C, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00 };
        static const uint8_t u4New[] = { 0xC7, 0x87, 0x6C, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

        static const uint8_t u5Old[] = { 0xB8, 0x01, 0x00, 0x00, 0x00 };
        static const uint8_t u5New[] = { 0xB8, 0x00, 0x00, 0x00, 0x00 };

        // immOffset is the offset of a little endian imm32 inside `replacement`
        // that gets overwritten with the configured interpolation count, so the
        // count is baked into the bytes we write rather than patched in later.
        const Patch patches[] = {
            { 0x20DA4F, u1Old, u1New, sizeof(u1Old), -1, unlock, "U1/frame-count-fallback" },
            { 0x1A5DE4, u2Old, u2New, sizeof(u2Old), -1, unlock, "U2/model-downgrade" },
            { 0x1A517D, u3Old, u3New, sizeof(u3Old), 1, unlock, "U3/default-ceiling" },
            { 0x1A45C2, u4Old, u4New, sizeof(u4Old), 6, unlock, "U4/override-clamp" },
            { 0x20973B, u5Old, u5New, sizeof(u5Old), 1, unlock, "U5/reported-maximum" },
        };

        constexpr int32_t PatchCount = static_cast<int32_t>(sizeof(patches) / sizeof(patches[0]));

        Edited applied[PatchCount] {};
        int32_t appliedCount = 0;
        int32_t skipped = 0;

        // Phase 1: validate every enabled patch and the live bytes under it.
        // Nothing is written unless the whole table passes, so a malformed
        // image cannot leave a partially patched provider behind.
        for (int32_t i = 0; i < PatchCount; i++)
        {
            const auto& patch = patches[i];

            if (!patch.enabled)
            {
                skipped++;
                continue;
            }

            const char* refusal = ValidatePatch(base, patch);

            if (refusal != nullptr)
            {
                LOG_WARN("XeFG unlock: {} at {:#x} refused: {}, no bytes changed", patch.name, patch.rva, refusal);
                return false;
            }

            for (int32_t j = 0; j < i; j++)
            {
                const auto& other = patches[j];

                if (!other.enabled)
                    continue;

                if (patch.rva < other.rva + other.size && other.rva < patch.rva + patch.size)
                {
                    LOG_WARN("XeFG unlock: {} at {:#x} overlaps {} at {:#x}, no bytes changed", patch.name, patch.rva,
                             other.name, other.rva);
                    return false;
                }
            }

            if (memcmp(base + patch.rva, patch.expected, patch.size) != 0)
            {
                LOG_WARN("XeFG unlock: {} at {:#x} has unexpected bytes ({}), no bytes changed", patch.name, patch.rva,
                         ToHex(base + patch.rva, patch.size));
                return false;
            }
        }

        // Phase 2: apply. A write that does not verify rolls the whole set
        // back and re-verifies it, so "refused" means byte-identical to the
        // provider's own image.
        for (const auto& patch : patches)
        {
            if (!patch.enabled)
                continue;

            uint8_t* dst = base + patch.rva;
            uint8_t buffer[16] {};
            const uint8_t* replacement = patch.replacement;

            if (patch.immOffset >= 0)
            {
                memcpy(buffer, patch.replacement, patch.size);
                buffer[patch.immOffset + 0] = static_cast<uint8_t>(maxInterp & 0xFF);
                buffer[patch.immOffset + 1] = static_cast<uint8_t>((maxInterp >> 8) & 0xFF);
                buffer[patch.immOffset + 2] = static_cast<uint8_t>((maxInterp >> 16) & 0xFF);
                buffer[patch.immOffset + 3] = static_cast<uint8_t>((maxInterp >> 24) & 0xFF);
                replacement = buffer;
            }

            if (!WriteVerified(dst, replacement, patch.size))
            {
                LOG_WARN("XeFG unlock: {} at {:#x} failed write verification, rolling back", patch.name, patch.rva);

                if (!Rollback(applied, appliedCount))
                    LOG_ERROR("XeFG unlock: rollback of {} patch(es) did not verify", appliedCount);

                return false;
            }

            applied[appliedCount] = { dst, patch.expected, patch.size };
            appliedCount++;

            LOG_INFO("XeFG unlock: {} patched at {:#x} -> {}", patch.name, patch.rva, ToHex(dst, patch.size));
        }

        _applied = true;

        LOG_INFO("XeFG unlock: {} of {} patches applied ({} skipped), MFG enabled up to {}X", appliedCount, PatchCount,
                 skipped, maxInterp + 1);

        // The provider emits every generated frame of a burst back to back above
        // 2X, which is only reachable now that the multi frame path is unlocked.
        // Independent of the patches above, and harmless if it fails.
        if (unlock)
            XeFGPacing::Install(base);

        return true;
    }

  private:
    // The provider reports an interpolation frame count N, where N=1 is plain 2X.
    //
    // This was 5, justified as "the combo box lists 2X..6X" - which was circular,
    // since that combo box is ours. The patches below write N as a 4 byte
    // immediate, so the encoding has never been what limits this. The ceiling is
    // now the shared sanity bound, and what the user actually gets is decided by
    // XeFG\MaxInterpolatedFrames.
    static constexpr int32_t MaxReportedInterpolations = Config::XeFGMaxInterpolations;

    // Build identity of the libxess_fg.dll these offsets were derived from.
    static constexpr uint32_t KnownBuildStamp = 0x69CB0F4D;
    static constexpr uint32_t KnownSizeOfImage = 0x015ED000;

    struct Patch
    {
        uint32_t rva;
        const uint8_t* expected;
        const uint8_t* replacement;
        uint32_t size;
        int32_t immOffset;
        bool enabled;
        const char* name;
    };

    struct Edited
    {
        uint8_t* dst;
        const uint8_t* original;
        uint32_t size;
    };

    inline static bool _applied = false;

    // Everything that can be checked without writing. nullptr means valid.
    static const char* ValidatePatch(const uint8_t* base, const Patch& patch)
    {
        if (patch.size == 0 || patch.size > 16)
            return "patch size is outside the 16 byte staging buffer";

        if (patch.immOffset < -1 ||
            (patch.immOffset >= 0 && static_cast<uint32_t>(patch.immOffset) + 4 > patch.size))
            return "immediate offset is outside the replacement";

        if (const char* refusal = PeGuard::ValidateExecutableRange(base, patch.rva, patch.size))
            return refusal;

        // U1 turns a conditional jump into a 5 byte E9; its displacement is
        // part of the replacement, so it is a jump target that must stay in
        // .text too.
        uint32_t target = 0;

        if (PeGuard::Rel32Target(patch.rva, patch.replacement, patch.size, target) &&
            PeGuard::ValidateExecutableRange(base, target, 1) != nullptr)
            return "patch jump target lies outside .text";

        return nullptr;
    }

    static bool WriteRaw(uint8_t* dst, const uint8_t* bytes, uint32_t size)
    {
        DWORD oldProtect = 0;

        if (!VirtualProtect(dst, size, PAGE_EXECUTE_READWRITE, &oldProtect))
            return false;

        memcpy(dst, bytes, size);

        // A stale instruction cache is a silent patch failure on x86 only in
        // theory, but the call itself must not be skipped: report whether it
        // succeeded so a failed flush cannot pass as an applied patch.
        const bool flushed = FlushInstructionCache(GetCurrentProcess(), dst, size) != FALSE;

        DWORD ignored = 0;

        if (!VirtualProtect(dst, size, oldProtect, &ignored))
            return false;

        return flushed;
    }

    static bool WriteVerified(uint8_t* dst, const uint8_t* bytes, uint32_t size)
    {
        return WriteRaw(dst, bytes, size) && memcmp(dst, bytes, size) == 0;
    }

    static bool Rollback(const Edited* applied, int32_t count)
    {
        if (count == 0)
            return true;

        // Undo newest first so the image ends up exactly as the provider shipped it.
        int32_t failed = 0;

        for (int32_t i = count - 1; i >= 0; i--)
        {
            if (!WriteVerified(applied[i].dst, applied[i].original, applied[i].size))
                failed++;
        }

        if (failed == 0)
            LOG_INFO("XeFG unlock: rolled back {} patch(es), restored bytes verified", count);

        return failed == 0;
    }

    static std::string ToHex(const uint8_t* bytes, uint32_t size)
    {
        static const char* digits = "0123456789ABCDEF";

        std::string out;
        out.reserve(size * 3);

        for (uint32_t i = 0; i < size; i++)
        {
            if (i > 0)
                out.push_back(' ');

            out.push_back(digits[bytes[i] >> 4]);
            out.push_back(digits[bytes[i] & 0xF]);
        }

        return out;
    }
};
