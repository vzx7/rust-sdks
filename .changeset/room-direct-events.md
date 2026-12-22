---
livekit: patch
livekit-ffi: patch
---

Report the complete active speaker list, ignore stale disconnects after participant replacement, and avoid waking readers for unchanged values. Add `Participant::is_local` and let typed rooms skip legacy data stream packet events while keeping complete stream readers.
