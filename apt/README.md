# ORBIT isolated APT test repository

This branch hosts a deliberately isolated test feed for ORBIT repository parsing and browsing. It is not a production source.

Base URL:

`https://raw.githubusercontent.com/sslonewolf23/ORBIT-Testing/orbit-test-repository/apt`

Suite: `orbit-test`
Component: `main`
Architecture: `iphoneos-arm64`

Security status: **UNSIGNED TEST FIXTURE**. ORBIT must not treat this feed as trusted. Use it only to validate source entry handling, Release/Packages parsing, package listing, and the explicit unsigned-source warning. Do not enable package installation from this feed. A later signed fixture must be created with a test-only OpenPGP key whose public key is explicitly imported into ORBIT's test trust store; never put the private key in this repository.

The single package record is metadata-only and intentionally has no downloadable archive. It is not installable.