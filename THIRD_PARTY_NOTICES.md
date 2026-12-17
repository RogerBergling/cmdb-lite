# Third-party notices

`cmdb-lite` is built with the following third-party components. Their licenses
apply to those components and their redistributions. This file is informational
and does not replace the license text shipped with each dependency. Before
public redistribution, include the complete license text for every bundled or
statically linked component, including SQLCipher, libsodium, OpenSSL, expat,
cJSON, webview, GTK/WebKitGTK, and—for the Flatpak—nmap and libpcap.

## Vendored in this repository

### cJSON 1.7.18

- Location: `third_party/cjson`
- License: MIT
- Copyright: Dave Gamble and cJSON contributors
- License text: `third_party/cjson/LICENSE`

## Fetched at build time

### webview/webview 0.12.0

- Location: fetched by CMake (`FetchContent`)
- License: MIT
- Copyright: Serge Zaitsev, Steffen André Langnes, and contributors
- Purpose: C API over GTK3/WebKitGTK on Linux and Win32/WebView2 on Windows.
- The application code uses the C API; the dependency itself is implemented in
  C++14 and is compiled into the executable.

### github.com/go-webauthn/webauthn v0.10.2

- Location: fetched by `go build` for `cmdb-server`
- License: BSD-3-Clause
- Copyright: Duo Security, Inc. and contributors
- Purpose: WebAuthn/passkey registration and assertion verification.
- The module is fetched by `go build`; its license text is available in the Go
  module cache and the project source repository.

## Linked system/runtime libraries

### SQLCipher

- License: BSD-style (SQLCipher Community Edition)
- Purpose: encrypted SQLite database engine.
- Copyright: Zetetic LLC and contributors.
- Distributions should ship the SQLCipher license text with the binary.

### libsodium

- License: ISC
- Purpose: Argon2id, randomness, BLAKE2b, constant-time comparison, memory
  wiping.
- Copyright: Frank Denis and contributors.

### libexpat

- License: MIT
- Purpose: bounded parsing of nmap XML output.
- Copyright: Expat maintainers and contributors.
- Linux packages normally depend on the distribution's expat library; Windows
  builds link it statically.

### golang.org/x/sys

- License: BSD-3-Clause
- Purpose: Windows registry, service control, and low-level Windows APIs used by
  `cmdb-server` and `cmdb-agent`.
- Copyright: The Go Authors.
- The module is fetched by `go build`; its license text is available in the Go
  module cache and should be included in redistributions of the Go binaries.

### github.com/ulikunitz/xz v0.5.18

- Location: fetched by `go build` for `cmdb-server`
- License: BSD-3-Clause
- Copyright: Ulrich Kunitz and contributors (2014–2022)
- Purpose: pure-Go xz decompression of the public NVD CVE 2.0 JSON release
  feeds (`CVE-all.json.xz` and `CVE-modified.json.xz`).
- The module is fetched by `go build`; its license text is available in the Go
  module cache and should be included in redistributions of the server binary.

### github.com/klauspost/compress v1.18.0

- Location: fetched by `go build` for `cmdb-server`
- License: BSD-3-Clause
- Copyright: The Go Authors and Klaus Post
- Purpose: pure-Go zstd decompression of Fedora `updateinfo` repository
  metadata (`.xml.zst`) containing CVE security advisories.
- The module is fetched by `go build`; its license text is available in the Go
  module cache and should be included in redistributions of the server binary.

### github.com/skip2/go-qrcode

- License: MIT
- Copyright: Tom Harwood
- Purpose: renders the TOTP `otpauth://` URI as a QR code during authenticator
  enrollment in `cmdb-server`.
- The module is fetched by `go build`; its license text is available in the Go
  module cache and should be included in redistributions of the server binary.

### GTK 3 and WebKitGTK 4.1 (Linux)

- GTK: LGPL-2.1-or-later
- WebKitGTK: LGPL-2.1-or-later and BSD-style components
- Purpose: native window and web rendering on Linux.
- These are dynamically linked system libraries; redistribution requirements
  depend on how the application is packaged.

### Microsoft Edge WebView2 (Windows)

- The WebView2 runtime is a Microsoft redistributable; the SDK headers and
  loader are subject to Microsoft's license terms.
- The WebView2 Evergreen Runtime is typically present on Windows 10/11. Older
  systems require the bootstrapper.
- The application uses the WebView2 API through `webview/webview`; the runtime is
  not bundled by this repository.

### OpenSSL / libcrypto

- License: Apache-2.0
- Purpose: cryptographic backend used by SQLCipher.
- Linux packages normally depend on the distribution's OpenSSL. Windows builds
  must ship a compatible OpenSSL library and its notices, or build SQLCipher
  against an approved crypto provider.

### nmap (optional runtime)

- License: Nmap Public Source License (NPSL) for the current release.
- Purpose: optional network discovery; invoked as an external executable.
- nmap is **not** bundled by the `.deb`/RPM/ZIP packages. The Flatpak bundles
  nmap; review the NPSL before redistributing it. Users install it separately
  for other packages.

### libpcap (Flatpak)

- License: BSD-3-Clause
- Purpose: packet capture library required by the bundled nmap.
- Bundled only in the self-contained Flatpak.

## Public vulnerability data sources

`cmdb-server` fetches, but does not bundle, public vulnerability metadata from
the CVE Program (CVE List V5 and CISA-ADP), CISA (KEV/Vulnrichment), NVD data
via the community `fkie-cad/nvd-json-data-feeds` mirror, OSV.dev, the GitHub
Advisory Database (CC-BY 4.0 per its README), ENISA EUVD, FIRST EPSS, and
distribution security trackers. Review and preserve the upstream attribution
and terms for any data redistributed from reports generated by the application.

## Build and test tools

CMake, Ninja, GCC/Clang, MSVC, pkg-config, cppcheck, Valgrind, and GitHub Actions
are build-time tools and are not redistributed with the application.
