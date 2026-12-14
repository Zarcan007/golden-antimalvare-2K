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
sudo apt install ./golden-antimalvare-2k_0.7.0_all.deb
```

The package requires Python 3, Tkinter, and `watchdog`. To rebuild it from the
included source on Debian or Ubuntu, install `dpkg-dev` and run:

```sh
./build-deb.sh
```

Run the unit tests with `python3 -m unittest discover -s tests`.

## Updates

The application checks the latest stable GitHub release at startup and when
you select **Güncellemeleri denetle**. It downloads the Windows installer or
Linux Debian package to your Downloads folder only after you confirm, and
verifies its SHA-256 digest against GitHub's release metadata. Installers are
never executed automatically.

Release assets must be named `GoldenAntiMalvare2KSetup.exe` for Windows and
`golden-antimalvare-2k_<version>_all.deb` for Linux. Upload the matching
platform installers to a stable GitHub release; do not mark it as a
prerelease.

## Windows build

The `Build Windows installer` GitHub Actions workflow builds the installer
from source using PyInstaller and Inno Setup. The current installer and Debian
package are stored at the repository root as
`GoldenAntiMalvare2KSetup.exe` and `golden-antimalvare-2k_0.7.0_all.deb`.
