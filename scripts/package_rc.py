"""Build and smoke test a local release archive from the repository root."""

import hashlib
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def git(*args):
    return subprocess.check_output(["git", *args])


def package():
    if git("status", "--porcelain", "--untracked-files=no"):
        raise RuntimeError("Commit tracked changes before packaging")
    revision = git("rev-parse", "HEAD").decode().strip()
    output = Path("dist")
    output.mkdir(exist_ok=True)
    archive = output / f"NEXUS-{revision[:12]}.zip"
    source = git(
        "archive",
        "--format=zip",
        revision,
        "apps",
        "docs",
        "scripts",
        "ml",
        "README.md",
        "LICENSE",
        "requirements.txt",
        "requirements-server.txt",
        "compose.yaml",
        "compose.public.yaml",
        "Caddyfile.public",
        "Dockerfile",
        ".dockerignore",
        "Caddyfile",
        ".gitignore",
    )
    dashboard = Path("apps/dashboard/dist")
    extension = Path("apps/extension/dist")
    if (extension / "manifest.json").read_bytes() != (
        extension.parent / "manifest.json"
    ).read_bytes():
        raise RuntimeError("Extension manifest differs from source")
    index = dashboard / "index.html"
    assets = re.findall(r'"/(assets/index-[\w-]+\.(?:js|css))"', index.read_text())
    if sorted(Path(name).suffix for name in assets) != [".css", ".js"]:
        raise RuntimeError("Unexpected dashboard build")
    with tempfile.TemporaryDirectory() as tmp:
        bundle = Path(tmp) / archive.name
        bundle.write_bytes(source)
        with zipfile.ZipFile(bundle, "a", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("REVISION.txt", revision + "\n")
            z.write(index)
            for name in assets:
                z.write(dashboard / name)
            for name in (
                "manifest.json",
                "popup.html",
                "popup.css",
                "popup.js",
                "worker.js",
                "icon16.png",
                "icon32.png",
                "icon48.png",
                "icon128.png",
            ):
                z.write(extension / name)
            for lib in ("react", "react-dom", "scheduler", "lucide-react"):
                z.write(
                    Path("apps/dashboard/node_modules") / lib / "LICENSE",
                    f"licenses/{lib}.txt",
                )
        # Reopen the finalized ZIP so Windows uses normalized archive paths.
        with zipfile.ZipFile(bundle) as z:
            z.extractall(Path(tmp) / "clean")
        subprocess.run(
            [sys.executable, "-m", "scripts.endurance", "--smoke"],
            cwd=Path(tmp) / "clean",
            check=True,
            timeout=60,
        )
        data = bundle.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        archive.write_bytes(data)
        archive.with_suffix(".zip.sha256").write_text(f"{digest}  {archive.name}\n")
        print(archive, digest)


if __name__ == "__main__":
    package()
