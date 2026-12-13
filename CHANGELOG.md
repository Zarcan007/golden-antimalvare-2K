# Changelog

## 0.7.0

- Rename the application to Neon Antimalvare 2K across the user interface,
  desktop entry, Linux package, Windows installer, and documentation.
- Migrate existing Golden Antimalvare settings and signatures to the new
  configuration directory on first launch.
- Rebuild distribution packages under the new product name.

## 0.6.0

- Scan ZIP archives nested inside ZIP members, including the member path in
  detections.
- Limit recursive archive inspection to two nested levels while preserving the
  existing per-archive file-count and uncompressed-member size limits.
- Rebuild the Windows installer from the current source with PyInstaller and
  Inno Setup, replacing the historical installer binary.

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
