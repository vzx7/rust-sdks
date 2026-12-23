---
webrtc-sys: patch
libwebrtc: patch
livekit: patch
livekit-ffi: patch
---

Fix TURN/TLS on Android failing with `unknown_ca` for servers whose root is not compiled into libwebrtc, such as Let's Encrypt. `init_android` now registers libwebrtc's platform certificate verifier, so the system trust store is consulted when the built-in roots find no path.
