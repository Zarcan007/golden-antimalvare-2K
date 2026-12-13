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
sudo apt install ./golden-antimalvare-2k_0.6.0_all.deb
```

The package requires Python 3, Tkinter, and `watchdog`. To rebuild it from the
included source on Debian or Ubuntu, install `dpkg-dev` and run:

```sh
./build-deb.sh
```

Run the unit tests with `python3 -m unittest discover -s tests`.

## Windows

The Windows installer is built from `golden_antimalvare.py` with PyInstaller
and Inno Setup by the `Build Windows installer` GitHub Actions workflow. The
workflow publishes `GoldenAntiMalvare2KSetup.exe` as a downloadable artifact;
the current installer is also stored in the repository root.
