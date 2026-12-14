# Golden AntiMalvare 2K

Golden AntiMalvare 2K is an early-stage local file scanner. It checks SHA-256
hashes and byte signatures, inspects ZIP members, watches selected folders, and
can move files marked as suspicious into quarantine. Results without a local
signature match are **unknown**, not proof that a file is safe. The included
signature set is intentionally small; this is not a replacement for a mature
antivirus product.

## Linux

Install the Debian package with:

```sh
sudo apt install ./golden-antimalvare-2k_0.8.0_all.deb
```

The package requires Python 3, Tkinter, and `watchdog`. To rebuild it from the
included source on Debian or Ubuntu, install `dpkg-dev` and run:

```sh
./build-deb.sh
```

Run the unit tests with `python3 -m unittest discover -s tests`.

## Updates

The application checks the latest stable GitHub release at startup and when
you select **Güncellemeleri denetle**. It downloads the Windows installer,
Linux Debian package, or macOS DMG to your Downloads folder only after you
confirm, and verifies its SHA-256 digest against GitHub's release metadata.
Installers are never executed automatically.

Release assets must be named `GoldenAntiMalvare2KSetup.exe` for Windows,
`golden-antimalvare-2k_<version>_all.deb` for Linux, and
`GoldenAntiMalvare2K-macOS.dmg` for macOS. Upload a matching platform
installer to a stable GitHub release; do not mark it as a prerelease. If a
release has no asset for the current platform, the app reports that no
platform-specific update is available.

## Platform builds

The v0.8.0 Windows and Linux builds and macOS app monitor Windows
compatibility-layer download folders, including Wine, Bottles, CrossOver,
Whisky, and Steam Proton prefixes. The Windows update is a version refresh;
no Windows-specific features were added.

The `Build macOS app` GitHub Actions workflow creates the macOS DMG. Open the
DMG and drag the app into Applications. The app is not signed or notarized, so
macOS may require opening it via Finder's context menu the first time.
The current Intel DMG, `GoldenAntiMalvare2K-macOS.dmg`, is stored in the
repository root. Apple Silicon Macs need Rosetta to run this Intel build.

On macOS, closing the window hides it while folder monitoring continues in the
background. Click the app in the Dock to reopen its window; choose **Quit**
from the app menu to stop monitoring and exit.
