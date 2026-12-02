#include "pch.h"
#include "DlssNr_Dx12_State.h"

bool DlssNr_Dx12::State::PrepareRunModels(ID3D12GraphicsCommandList* cmdList, ID3D12Device* device,
                                        const DlssNrFrameInfo& frame, const D3D12_RESOURCE_DESC& desc,
                                        DlssNr::ColorExtent native, DlssNr::ColorExtent work,
                                        float workScale, unsigned int requestedPasses)
{
    const auto& cfg = *Config::Instance();
    const auto uiCorrection = DlssNr::Profiles::CreationUICorrection(cfg, true,
        frame.FinishedPicture ? DlssNr::UICorrectionInput::FinishedPicture :
        frame.BeforeUpscale ? DlssNr::UICorrectionInput::Render : DlssNr::UICorrectionInput::Upscaled);
    outputStatus.uiCorrection = uiCorrection;
    const auto width = native.width, height = native.height;
    const auto workWidth = work.width, workHeight = work.height;
    DlssNrConstants input {};
    input.Width = workWidth;
    input.Height = workHeight;
    DlssNr_Common::SetInputFilter(input, width, height,
        static_cast<uint32_t>(cfg.DlssNrInputFilter.value_or_default()),
        outputStatus.optionContext.nativeDx12);
    nr.effectiveInputFilter = input.InputFilter;
    DlssNr_Common::SetSignalEncoding(input,
        static_cast<uint32_t>(cfg.DlssNrSignalEncoding.value_or_default()),
        outputStatus.optionContext.nativeDx12, frame.ColourIsLinearHdr);
    nr.effectiveSignalEncoding = input.SignalEncoding;
    const bool cropColor = frame.BeforeUpscale && (width != desc.Width || height != desc.Height);
    ReleaseSurfacesIfFormatChanged(desc.Format);

    const bool resolutionChanged =
        nr.width != width || nr.height != height || nr.workWidth != workWidth || nr.workHeight != workHeight;
    const bool placementChanged = nr.width != 0 && (nr.beforeUpscale != frame.BeforeUpscale ||
                                                    nr.rayReconstruction != frame.RayReconstruction ||
                                                    nr.finishedPicture != frame.FinishedPicture);

    // Tuning changes require rebuilding the feature, but not its scratch textures.
    const bool tuningChanged = !TuningMatchesFeature(cfg, requestedPasses, uiCorrection,
                                                    nr.effectiveInputFilter, nr.effectiveSignalEncoding);

    if (resolutionChanged || placementChanged || (nr.models[0].HasFeature() && tuningChanged))
    {
        // Parked rather than released: with frame generation the GPU can still be several frames
        // deep in work that references all of it.
        for (auto& model : nr.models)
            model.RetryAfterFailure();
        std::fill(std::begin(nr.passCreateFailed), std::end(nr.passCreateFailed), false);
        nr.reset = true;
        modelRunning = false;

        // Resolution and seam changes invalidate the scratch state. Tuning does not, and throwing
        // resources away for it would mean a reallocation every time a slider moves.
        if (resolutionChanged || placementChanged)
            RetireScratchSlab();
    }

    if (!EnsureScratchSlab(device, desc.Format, native, work, cropColor, requestedPasses > 1, workScale > 1.0f))
    {
        nr.failed = true;
        nr.reason = "the Neural Rendering staging textures could not be allocated";
        return false;
    }
    nr.workWidth = workWidth;
    nr.workHeight = workHeight;
    nr.width = width;
    nr.height = height;
    nr.beforeUpscale = frame.BeforeUpscale;
    nr.finishedPicture = frame.FinishedPicture;
    nr.rayReconstruction = frame.RayReconstruction;

    // Prepare at most one missing layer per submission. Repeated CPU calls in the same epoch
    // cannot evaluate creation work or create another layer before the first one is submitted.
    for (unsigned int pass = requestedPasses; pass < DlssNr::MaxPassCount; ++pass)
    {
        nr.models[pass].RetryAfterFailure();
        nr.passCreateFailed[pass] = false;
    }
    const unsigned int buildPasses = nr.passScratch ? requestedPasses : 1;
    for (unsigned int pass = 0; pass < buildPasses; ++pass)
    {
        if (nr.passCreateFailed[pass])
            break;
        bool ready = false;
        const auto prepared = nr.models[pass].Prepare(cmdList, device, workWidth, workHeight,
                                                      PassSettings(cfg, pass, uiCorrection, nr.effectiveInputFilter,
                                                                   nr.effectiveSignalEncoding),
                                                      frame.SubmissionEpoch, &ready);
        if (prepared != NVSDK_NGX_Result_Success)
        {
            nr.passCreateFailed[pass] = true;
            if (pass == 0)
            {
                nr.failed = true;
                nr.reason = "the NVIDIA NGX driver could not create Neural Rendering";
            }
            LOG_ERROR("DLSS-NR driver creation for pass {} failed: 0x{:X} ({})", pass + 1, prepared,
                      NgxResultName(prepared));
            return false;
        }
        nr.builtSettings[pass] = PassSettings(cfg, pass, uiCorrection, nr.effectiveInputFilter,
                                             nr.effectiveSignalEncoding);
        if (!ready)
            return false;
    }

    return true;
}

auto DlssNr_Dx12::State::NgxResultName(unsigned int r) -> const char*
{
    switch (r)
    {
    case 0x1:
        return "Success";
    case 0xBAD00001:
        return "FAIL_FeatureNotSupported";
    case 0xBAD00002:
        return "FAIL_PlatformError";
    case 0xBAD00003:
        return "FAIL_FeatureAlreadyExists";
    case 0xBAD00004:
        return "FAIL_FeatureNotFound";
    case 0xBAD00005:
        return "FAIL_InvalidParameter";
    case 0xBAD00006:
        return "FAIL_ScratchBufferTooSmall";
    case 0xBAD00007:
        return "FAIL_NotInitialized";
    case 0xBAD00008:
        return "FAIL_UnsupportedInputFormat";
    case 0xBAD00009:
        return "FAIL_RWFlagMissing";
    case 0xBAD0000A:
        return "FAIL_MissingInput";
    case 0xBAD0000B:
        return "FAIL_UnableToInitializeFeature";
    case 0xBAD0000C:
        return "FAIL_OutOfDate";
    case 0xBAD0000D:
        return "FAIL_OutOfGPUMemory";
    case 0xBAD0000E:
        return "FAIL_UnsupportedFormat";
    case 0xBAD0000F:
        return "FAIL_UnableToWriteToAppDataPath";
    case 0xBAD00010:
        return "FAIL_UnsupportedParameter";
    case 0xBAD00011:
        return "FAIL_Denied";
    case 0xBAD00012:
        return "FAIL_NotImplemented";
    default:
        return "unknown";
    }
}

auto DlssNr_Dx12::State::TuningMatchesFeature(const Config& cfg, unsigned int requestedPasses,
                                            unsigned int uiCorrection, unsigned int effectiveInputFilter,
                                            unsigned int effectiveSignalEncoding) -> bool
{
    for (unsigned int pass = 0; pass < requestedPasses; ++pass)
    {
        // A profile cannot be stale until its feature exists. This lets a user prepare pass 2 or 3
        // while running fewer layers without needlessly rebuilding pass 1.
        if (!nr.models[pass].HasFeature())
            continue;

        if (nr.builtSettings[pass] != PassSettings(cfg, pass, uiCorrection, effectiveInputFilter, effectiveSignalEncoding))
            return false;
    }

    return true;
}
