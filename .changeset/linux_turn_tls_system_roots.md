---
webrtc-sys: patch
libwebrtc: patch
livekit: patch
livekit-ffi: patch
---

Fix TURN/TLS on Linux failing with `unknown_ca` for servers whose root is not compiled into libwebrtc, such as Let's Encrypt or a private CA. The system trust store is now consulted when the built-in roots find no path.
