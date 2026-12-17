# /// script
# requires-python = ">=3.14,<3.15"
# dependencies = ["pyodide-build[resolve]==0.39.1"]
# ///
"""Rebuild the bundled google-re2 and PyYAML wheels for Pyodide.

    uv run --python 3.14 scripts/build-native-wheels.py

pySigma 2.x depends on google-re2 (a C++ extension with no Pyodide wheel) and,
from 2.2, on PyYAML >= 6.0.4 (Pyodide ships 6.0.3). This script cross-compiles
both, with their native libraries linked statically:

  google-re2  <- RE2 + Abseil (CMake, static, -fPIC)
  PyYAML      <- libyaml       (CMake, static, -fPIC), for the C loader

Every source is pinned (git tag + commit, or sdist SHA-256). The only source
changes are build-system changes, applied below and documented in
packages/pysigma-node/src/wheels/README.md. See build-jq-wheel.py for jq.

Environment:
  PYODIDE_XBUILDENV_PATH  build cache (default: .jq-xbuildenv/, gitignored)
  PYODIDE_XBUILDENV_URL   cross-build env URL, if pyodide.github.io (which
                          serves the version index) is unreachable
"""

import hashlib
import os
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "packages/pysigma-node/src/wheels"
PYODIDE_VERSION = "314.0.8"

GIT_SOURCES = {
    "abseil": ("https://github.com/abseil/abseil-cpp", "20250814.1",
               "d38452e1ee03523a208362186fd42248ff2609f6"),
    "re2": ("https://github.com/google/re2", "2026-12-08",
            "bacc11854a14cb9dc628f95a489c611a15268431"),
    "libyaml": ("https://github.com/yaml/libyaml", "0.2.5",
                "2c891fc7a770e8ba2fec34fc6b545c672beb37e6"),
    # Only its LICENSE is read: the headers come from the pinned PyPI build dep.
    "pybind11": ("https://github.com/pybind/pybind11", "v3.1.0",
                 "97bf890db679505a14dfe547a5e77bb2bd05dc90"),
}
SDISTS = {
    "google-re2": (
        "https://files.pythonhosted.org/packages/60/17/"
        "6f4b92aa26860a5e9594addcd3511e9f58edde60a6c541c8064c8bbd420f/"
        "google_re2-1.1.20261208.tar.gz",
        "5698d1fd7936d13267d16234db874856c8b8ee85764b9537cfc7d4c09ef82951",
        "google_re2-1.1.20261208",
    ),
    "pyyaml": (
        "https://files.pythonhosted.org/packages/e8/84/"
        "61687654a726c5a28b92f74c70745ee9bf769167e0222135399fe183abbe/"
        "pyyaml-6.0.5.tar.gz",
        "0a4ff1cc504d5eb9d6b29df2b701379809d9a98a6d30c09a0ae135feb9b3b5f4",
        "pyyaml-6.0.5",
    ),
}
# Build-time Python dependencies, pinned for reproducibility.
BUILD_CONSTRAINTS = ["pybind11==3.1.0", "Cython==3.3.2", "setuptools==84.2.1"]

RE2_SETUP_ORIGINAL = """ext_module = setuptools.Extension(
    name='_re2',
    sources=['_re2.cc'],
    include_dirs=list(include_dirs()),
    libraries=['re2'],
    extra_compile_args=['-fvisibility=hidden'],
)"""
RE2_SETUP_PATCHED = """# Cross-build for Pyodide: link RE2 and Abseil statically from RE2_PREFIX
# (libraries in the order `pkg-config --static --libs re2` reports, minus
# -pthread, which Pyodide does not support).
_prefix = os.environ['RE2_PREFIX']
_libs = os.environ['RE2_LIBS'].split()
ext_module = setuptools.Extension(
    name='_re2',
    sources=['_re2.cc'],
    include_dirs=list(include_dirs()) + [os.path.join(_prefix, 'include')],
    library_dirs=[os.path.join(_prefix, 'lib')],
    libraries=_libs,
    extra_compile_args=['-fvisibility=hidden', '-std=c++17'],
)"""


def run(*args: str, env: dict | None = None, cwd: Path | None = None) -> str:
    print("+", shlex.join(args), flush=True)
    return subprocess.run(
        args, check=True, env=env, cwd=cwd, text=True, stdout=subprocess.PIPE
    ).stdout


def clone(name: str, dest: Path) -> Path:
    url, tag, commit = GIT_SOURCES[name]
    path = dest / name
    run("git", "clone", "--quiet", "--depth", "1", "--branch", tag, url, str(path))
    head = run("git", "-C", str(path), "rev-parse", "HEAD").strip()
    if head != commit:
        raise RuntimeError(f"{name} {tag} is {head}, expected {commit}")
    return path


def fetch_sdist(name: str, dest: Path) -> Path:
    url, sha256, folder = SDISTS[name]
    with urllib.request.urlopen(url) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise RuntimeError(f"{name} sdist checksum mismatch")
    archive = dest / f"{name}.tar.gz"
    archive.write_bytes(data)
    with tarfile.open(archive) as sdist:
        sdist.extractall(dest, filter="data")
    return dest / folder


def emscripten_env(xbuildenv: Path) -> tuple[dict, str]:
    """Environment with emsdk activated, plus Pyodide's C flags minus -I paths."""
    emsdk = run("pyodide", "config", "get", "emscripten_dir").strip()
    emsdk_root = Path(emsdk).parents[1]
    script = f"source {emsdk_root / 'emsdk_env.sh'} >/dev/null 2>&1 && env -0"
    raw = subprocess.run(["bash", "-c", script], check=True, stdout=subprocess.PIPE).stdout
    env = dict(item.split("=", 1) for item in raw.decode().split("\0") if "=" in item)
    cflags = run("pyodide", "config", "get", "cflags").split()
    flags = " ".join(f for f in cflags if not f.startswith("-I"))
    return env, flags


def cmake_static(src: Path, build: Path, prefix: Path, env: dict, flags: str, *extra: str) -> None:
    run(
        "emcmake", "cmake", "-S", str(src), "-B", str(build), "-G", "Ninja",
        "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_INSTALL_PREFIX={prefix}",
        f"-DCMAKE_PREFIX_PATH={prefix}", f"-DCMAKE_FIND_ROOT_PATH={prefix}",
        "-DCMAKE_POSITION_INDEPENDENT_CODE=ON", "-DBUILD_SHARED_LIBS=OFF",
        "-DBUILD_TESTING=OFF", f"-DCMAKE_C_FLAGS={flags}", f"-DCMAKE_CXX_FLAGS={flags}",
        *extra, env=env,
    )
    run("cmake", "--build", str(build), "-j", str(os.cpu_count() or 4), env=env)
    run("cmake", "--install", str(build), env=env)


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    cache = Path(os.environ.get("PYODIDE_XBUILDENV_PATH", ROOT / ".jq-xbuildenv"))
    os.environ["PYODIDE_XBUILDENV_PATH"] = str(cache)
    install = ["pyodide", "xbuildenv", "install", PYODIDE_VERSION, "--path", str(cache)]
    if url := os.environ.get("PYODIDE_XBUILDENV_URL"):
        install += ["--url", url]
    run(*install)
    run("pyodide", "xbuildenv", "install-emscripten")
    env, flags = emscripten_env(cache)

    with tempfile.TemporaryDirectory(prefix="pysigma-native-") as tmp_name:
        tmp = Path(tmp_name)
        prefix = tmp / "prefix"
        constraints = tmp / "constraints.txt"
        constraints.write_text("\n".join(BUILD_CONSTRAINTS) + "\n")

        abseil, re2, libyaml, pybind11 = (
            clone(n, tmp / "src") for n in ("abseil", "re2", "libyaml", "pybind11")
        )
        cmake_static(abseil, tmp / "build/abseil", prefix, env, flags,
                     "-DCMAKE_CXX_STANDARD=17", "-DABSL_PROPAGATE_CXX_STD=ON",
                     "-DABSL_ENABLE_INSTALL=ON")
        cmake_static(re2, tmp / "build/re2", prefix, env, flags,
                     "-DCMAKE_CXX_STANDARD=17", "-DRE2_BUILD_TESTING=OFF")
        cmake_static(libyaml, tmp / "build/libyaml", prefix, env, flags)

        # google-re2: build-system patch only (see README).
        re2_py = fetch_sdist("google-re2", tmp)
        setup = re2_py / "setup.py"
        text = setup.read_text()
        if RE2_SETUP_ORIGINAL not in text:
            raise RuntimeError("google-re2 setup.py changed; review the cross-build patch")
        setup.write_text(text.replace(RE2_SETUP_ORIGINAL, RE2_SETUP_PATCHED))
        (re2_py / "pyproject.toml").write_text(
            '[build-system]\nrequires = ["setuptools", "pybind11"]\n'
            'build-backend = "setuptools.build_meta"\n'
        )
        libs = run("pkg-config", "--static", "--libs-only-l", "re2",
                   env={**env, "PKG_CONFIG_PATH": str(prefix / "lib/pkgconfig")})
        build_env = {**os.environ, "PIP_CONSTRAINT": str(constraints)}
        run("pyodide", "build", str(re2_py), "--outdir", str(OUTPUT),
            env={**build_env, "RE2_PREFIX": str(prefix),
                 "RE2_LIBS": " ".join(l.removeprefix("-l") for l in libs.split())})

        # PyYAML: unmodified, built against the static libyaml (C loader required).
        pyyaml = fetch_sdist("pyyaml", tmp)
        run("pyodide", "build", str(pyyaml), "--outdir", str(OUTPUT),
            env={**build_env, "PYYAML_FORCE_LIBYAML": "1",
                 "CFLAGS": f"-I{prefix / 'include'}", "LDFLAGS": f"-L{prefix / 'lib'}"})

        notices = [
            ("google-re2 (Python bindings) and RE2", re2 / "LICENSE"),
            ("Abseil", abseil / "LICENSE"),
            ("pybind11 (headers compiled into google-re2)", pybind11 / "LICENSE"),
            ("PyYAML", pyyaml / "LICENSE"),
            ("libyaml", libyaml / "License"),
        ]
        (OUTPUT / "LICENSES-re2-pyyaml.txt").write_text(
            "\n\n".join(f"{title}\n\n{path.read_text()}" for title, path in notices)
        )

    for wheel in sorted(OUTPUT.glob("*.whl")):
        print(hashlib.sha256(wheel.read_bytes()).hexdigest(), wheel.name)


if __name__ == "__main__":
    main()
