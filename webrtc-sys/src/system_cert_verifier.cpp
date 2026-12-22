/*
 * Copyright 2026 LiveKit, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "livekit/system_cert_verifier.h"

#include <memory>
#include <utility>
#include <vector>

#include "rtc_base/buffer.h"
#include "rtc_base/platform_certificate_verifier.h"
#include "rtc_base/ssl_certificate.h"
#include "webrtc-sys/src/system_cert_verifier.rs.h"

namespace livekit_ffi {
namespace {

// libwebrtc consults this only after its built-in roots have failed, and
// checks the host name itself.
class SystemCertVerifier : public webrtc::SSLCertificateVerifier {
 public:
  bool VerifyChain(const webrtc::SSLCertChain& chain) override {
    std::vector<DerCertificate> certificates;
    for (size_t i = 0; i < chain.GetSize(); ++i) {
      webrtc::Buffer der;
      chain.Get(i).ToDER(&der);
      DerCertificate certificate;
      certificate.data.reserve(der.size());
      for (size_t j = 0; j < der.size(); ++j) {
        certificate.data.push_back(der.data()[j]);
      }
      certificates.push_back(std::move(certificate));
    }
    return verify_server_chain(rust::Slice<const DerCertificate>(
        certificates.data(), certificates.size()));
  }
};

std::unique_ptr<webrtc::SSLCertificateVerifier> create_system_cert_verifier() {
  return std::make_unique<SystemCertVerifier>();
}

}  // namespace

void install_system_cert_verifier() {
  webrtc::SetPlatformCertificateVerifierFactory(&create_system_cert_verifier);
}

}  // namespace livekit_ffi
