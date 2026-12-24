# OWASP CRS import target (INACTIVE)

Phase 1 does not vendor OWASP Core Rule Set files. When integration begins:

1. Pin a specific CRS release version.
2. Vendor the release checksum with the files.
3. Record the exact version in `docs/architecture/technology-decisions.md`.
4. Start in detection-only mode and monitor matches before enforcement.

Do not copy an unversioned rule dump into this directory.
