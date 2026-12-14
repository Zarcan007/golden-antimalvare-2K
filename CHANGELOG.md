# Changelog

## 0.8.0

- Add a native macOS app bundle distributed as a DMG.
- Support checking and downloading macOS release updates from GitHub.
- Store macOS settings and signatures in the standard Application Support
  directory; closing the window keeps the app monitoring in the background,
  and selecting Quit exits it cleanly.
- Monitor Downloads folders in common Wine, Bottles, CrossOver, Whisky, and
  Steam Proton prefixes on macOS and Linux; quick scans include these folders.
- Rebuild the Linux Debian package and Windows installer for v0.8.0. The
  Windows update only refreshes the displayed/package version.

## 0.7.0

- Check GitHub's latest stable release automatically at startup or on demand.
- Download platform-matched release installers directly from the repository
  after verifying the SHA-256 digest published by GitHub. Downloads are not
  installed or executed automatically.
- Bound total expanded ZIP scan size and report incomplete archive scans
  instead of treating skipped content as clean.
- Rebuild the Windows installer and Linux package from the 0.7.0 source.

## 0.6.0

- Scan ZIP archives nested inside ZIP members, including the member path in
  detections.
- Limit recursive archive inspection to two nested levels while preserving the
  existing per-archive file-count and uncompressed-member size limits.

## 0.5.0

- Validate imported signature databases before saving them, including SHA-256
  keys, byte-signature entries, empty patterns, and supported size limits.
- Handle malformed or non-object signature database files without crashing
  scans; invalid local databases fall back to the built-in test signature.
- Display the application version from the source version constant.
- Add the scanner source, focused unit tests, and a repeatable Debian package
  build script. Correct the desktop entry description.

This release updates the Linux package only. The Windows installer has not
been rebuilt because its source and build configuration are not present in the
repository.
