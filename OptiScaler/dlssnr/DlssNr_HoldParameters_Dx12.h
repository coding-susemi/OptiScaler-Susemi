#pragma once

#include <array>
#include <nvsdk_ngx.h>

// The held frame keeps its sampling/exposure metadata. Original call parameters
// are restored after NR and SR, including failed evaluates.
class NrHoldParameters_Dx12
{
    template <typename T> struct Value
    {
        const char* name;
        T held = 0, live = 0;
        bool valid = false, changed = false;
    };
    std::array<Value<float>, 7> values {{
        { NVSDK_NGX_Parameter_Jitter_Offset_X }, { NVSDK_NGX_Parameter_Jitter_Offset_Y },
        { NVSDK_NGX_Parameter_MV_Scale_X }, { NVSDK_NGX_Parameter_MV_Scale_Y },
        { NVSDK_NGX_Parameter_DLSS_Pre_Exposure }, { NVSDK_NGX_Parameter_DLSS_Exposure_Scale },
        { NVSDK_NGX_Parameter_FrameTimeDeltaInMsec }
    }};
    std::array<Value<unsigned int>, 8> regions {{
        { NVSDK_NGX_Parameter_DLSS_Render_Subrect_Dimensions_Width },
        { NVSDK_NGX_Parameter_DLSS_Render_Subrect_Dimensions_Height },
        { NVSDK_NGX_Parameter_DLSS_Input_Color_Subrect_Base_X },
        { NVSDK_NGX_Parameter_DLSS_Input_Color_Subrect_Base_Y },
        { NVSDK_NGX_Parameter_DLSS_Input_Depth_Subrect_Base_X },
        { NVSDK_NGX_Parameter_DLSS_Input_Depth_Subrect_Base_Y },
        { NVSDK_NGX_Parameter_DLSS_Input_MV_SubrectBase_X },
        { NVSDK_NGX_Parameter_DLSS_Input_MV_SubrectBase_Y }
    }};
    unsigned int liveReset = 0;
    bool resetChanged = false;

    void ForEach(auto&& operation)
    {
        for (auto& value : values) operation(value);
        for (auto& region : regions) operation(region);
    }

  public:
    static bool GameReset(NVSDK_NGX_Parameter* params)
    {
        unsigned u = 0;
        int i = 0;
        return params->Get(NVSDK_NGX_Parameter_Reset, &u) == NVSDK_NGX_Result_Success ? u != 0 :
               params->Get(NVSDK_NGX_Parameter_Reset, &i) == NVSDK_NGX_Result_Success && i != 0;
    }
    // The basic four-texture snapshot cannot prove the vendor's optional guides
    // are frozen. Reject them even when their resource addresses never change.
    static bool HasUnfrozenGuides(auto&& get)
    {
        for (const auto* key : { NVSDK_NGX_Parameter_DLSS_Input_Bias_Current_Color_Mask, NVSDK_NGX_Parameter_TransparencyMask,
            NVSDK_NGX_Parameter_GBuffer_Albedo, NVSDK_NGX_Parameter_GBuffer_Roughness, NVSDK_NGX_Parameter_GBuffer_Metallic,
            NVSDK_NGX_Parameter_GBuffer_Specular, NVSDK_NGX_Parameter_GBuffer_Subsurface, NVSDK_NGX_Parameter_GBuffer_Normals,
            NVSDK_NGX_Parameter_GBuffer_ShadingModelId, NVSDK_NGX_Parameter_GBuffer_MaterialId,
            NVSDK_NGX_Parameter_GBuffer_Atrrib_8, NVSDK_NGX_Parameter_GBuffer_Atrrib_9, NVSDK_NGX_Parameter_GBuffer_Atrrib_10,
            NVSDK_NGX_Parameter_GBuffer_Atrrib_11, NVSDK_NGX_Parameter_GBuffer_Atrrib_12, NVSDK_NGX_Parameter_GBuffer_Atrrib_13,
            NVSDK_NGX_Parameter_GBuffer_Atrrib_14, NVSDK_NGX_Parameter_GBuffer_Atrrib_15, NVSDK_NGX_Parameter_MotionVectors3D,
            NVSDK_NGX_Parameter_IsParticleMask, NVSDK_NGX_Parameter_AnimatedTextureMask, NVSDK_NGX_Parameter_DepthHighRes,
            NVSDK_NGX_Parameter_Position_ViewSpace, NVSDK_NGX_Parameter_RayTracingHitDistance,
            NVSDK_NGX_Parameter_MotionVectorsReflection, NVSDK_NGX_Parameter_GBuffer_DiffuseAlbedo,
            NVSDK_NGX_Parameter_GBuffer_SpecularAlbedo, NVSDK_NGX_Parameter_GBuffer_IndirectAlbedo,
            NVSDK_NGX_Parameter_GBuffer_SpecularMvec, NVSDK_NGX_Parameter_GBuffer_DisocclusionMask })
            if (get(key)) return true;
        return false;
    }
    void Capture(NVSDK_NGX_Parameter* params)
    {
        ForEach([&](auto& value) {
            value.valid = params->Get(value.name, &value.held) == NVSDK_NGX_Result_Success;
        });
    }
    bool SameRegions(NVSDK_NGX_Parameter* params) const
    {
        for (const auto& value : values)
        {
            float live = 0;
            if ((params->Get(value.name, &live) == NVSDK_NGX_Result_Success) != value.valid)
                return false;
        }
        for (const auto& region : regions)
        {
            unsigned live = 0;
            const bool valid = params->Get(region.name, &live) == NVSDK_NGX_Result_Success;
            if (valid != region.valid || (valid && live != region.held))
                return false;
        }
        return true;
    }
    void Apply(NVSDK_NGX_Parameter* params, bool frozen = true, bool forceReset = true)
    {
        ForEach([&](auto& value) {
            value.changed = frozen && value.valid && params->Get(value.name, &value.live) == NVSDK_NGX_Result_Success;
            if (value.changed)
                params->Set(value.name, value.held);
        });
        // A verified replay keeps the caller's reset exactly as supplied (including absence).
        resetChanged = forceReset;
        if (!forceReset)
            return;
        liveReset = 0;
        params->Get(NVSDK_NGX_Parameter_Reset, &liveReset);
        params->Set(NVSDK_NGX_Parameter_Reset, 1u);
    }
    void Restore(NVSDK_NGX_Parameter* params)
    {
        ForEach([&](auto& value) {
            if (value.changed)
                params->Set(value.name, value.live);
            value.changed = false;
        });
        if (resetChanged)
            params->Set(NVSDK_NGX_Parameter_Reset, liveReset);
        resetChanged = false;
    }
};
