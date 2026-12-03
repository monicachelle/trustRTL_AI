"""
Download the paper's dataset (GHOST benchmarks, reference [14]) automatically.

  python get_dataset.py                 # download into data/GHOST_benchmarks
  python get_dataset.py --force         # replace what is there with the full download
  python get_dataset.py --from-zip X.zip  # use a zip you downloaded yourself in the browser

The zip of this project already contains the 14 designs the paper uses (with their
license files). This script fetches the COMPLETE repository (HT-free originals,
netlists, scripts) at the exact commit the ground truth was checked against.

Method: 'git clone' if git is installed, otherwise a direct download of
https://github.com/NMSU-PEARL/GHOST_benchmarks/archive/<commit>.zip

Trust-Hub (only for the optional signature_engine.py) cannot be downloaded
automatically: it needs a free account at https://trust-hub.org.
"""
import argparse
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path

import config
from dataset import DESIGNS, check_dataset

REPO = "https://github.com/NMSU-PEARL/GHOST_benchmarks"
ZIP_URL = f"{REPO}/archive/{config.GHOST_COMMIT}.zip"


def via_git(target: Path) -> bool:
    if not shutil.which("git"):
        return False
    print(f"Cloning {REPO} ...")
    if subprocess.run(["git", "clone", REPO, str(target)]).returncode != 0:
        return False
    subprocess.run(["git", "-C", str(target), "checkout", "-q", config.GHOST_COMMIT])
    return True


def from_zip(zip_path: Path, target: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(zip_path) as z:
            z.extractall(tmp)
        roots = [p for p in Path(tmp).iterdir() if p.is_dir()]
        src = roots[0] if len(roots) == 1 else Path(tmp)   # GitHub zips have one top folder
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(target))


def via_download(target: Path) -> bool:
    print(f"Downloading {ZIP_URL} ...")
    with tempfile.TemporaryDirectory() as tmp:
        zp = Path(tmp) / "ghost.zip"
        try:
            urllib.request.urlretrieve(ZIP_URL, zp)
        except Exception as e:
            print(f"Download failed: {e}")
            return False
        from_zip(zp, target)
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="delete the existing dataset folder first")
    ap.add_argument("--from-zip", help="path to GHOST_benchmarks zip downloaded manually")
    args = ap.parse_args()
    target = config.GHOST_DIR

    if target.exists() and not check_dataset() and not args.force and not args.from_zip:
        print(f"Dataset already present in {target} (all 14 designs found). Use --force to re-download.")
        return
    if target.exists() or target.is_symlink():
        if target.is_symlink():
            target.unlink()
        else:
            shutil.rmtree(target)

    if args.from_zip:
        from_zip(Path(args.from_zip), target)
    elif not (via_git(target) or via_download(target)):
        raise SystemExit(f"Could not download automatically. Open {ZIP_URL} in your browser, save the zip, "
                         f"then run:  python get_dataset.py --from-zip <that file>")

    missing = check_dataset()
    if missing:
        raise SystemExit(f"Downloaded, but files are missing, e.g. {missing[0]}")
    print(f"\nOK - dataset in {target}")
    for d in DESIGNS:
        print(f"  {d.ht_id:11s} Type {d.ht_type}  {d.trigger_mech:22s} {d.cleaned}")


if __name__ == "__main__":
    main()
