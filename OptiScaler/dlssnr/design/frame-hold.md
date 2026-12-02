# Frame hold

D3D12 hold freezes owned colour, depth, motion, exposure and sampling metadata while model/composition settings change. Original game resources and parameter bindings are preserved. Release resumes live input.

Shape or placement changes invalidate the capture. Reset discards unsubmitted captures; GPU completion protects retirement. Finished-picture hold uses one clean snapshot per feature, independent of rotating presentation buffers, with fence-protected reuse.

The game simulation continues while the NR image is frozen. Native Vulkan does not implement this input-hold path. See [presentation bridges](../../../docs/NR-FINISHED-BRIDGES.md).

`HoldDedup=false` preserves the original per-evaluation tuning reset. Enable
**Hold frame** and **Preserve held frame history** on a before-SR or deferred
route to keep an explicitly frozen native DX12 DLSS SR input across evaluations.
The initial capture, a cut, changed extent/subrect/route, and returning to live
input reset history; a verified replay does not synthesize a game reset. The
non-finished deferred route can copy its last completed composed output without
re-running NR or private SR. Release the hold to see live tuning edits again.
RR, unheld frames and unfrozen optional masks do not use the dedup shortcut.
Neither 30 FPS, a zero frame delta nor a reused texture address proves a repeat.

`WeakStabilization=false` leaves the normal deferred SR contribution unfiltered.
Enabling it adds 15% motion-reprojected prior edit to 85% current edit there.
A reset starts from the current edit. RR retains the existing residual
accumulator and its own settings; the filters do not stack.
