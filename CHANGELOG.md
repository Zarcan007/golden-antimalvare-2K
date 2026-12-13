# Changelog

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
