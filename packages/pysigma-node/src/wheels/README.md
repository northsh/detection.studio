# Bundled WebAssembly wheels

Native Python packages that Pyodide does not ship (or ships too old a version
of), cross-built for Pyodide's ABI (CPython 3.14, Emscripten 5.0.3, Pyodide ABI
2026.0, i.e. any Pyodide 314.x) and checked in, so normal installs and CI need
no C toolchain.

| Wheel | Why | Native code |
| --- | --- | --- |
| `jq-1.13.0-…whl` | pySigma field access | libjq 1.8.2 + Oniguruma 6.9.10 |
| `google_re2-1.1.20261208-…whl` | required by pySigma 2.x | RE2 2026-12-08 + Abseil 20250814.1, pybind11 3.1.0 |
| `pyyaml-6.0.5-…whl` | pySigma 2.2+ needs PyYAML ≥ 6.0.4; Pyodide ships 6.0.3 | libyaml 0.2.5 (C loader) |

The wheels are inlined by tsup's binary loader. At boot the engine writes them
to Pyodide's virtual filesystem and installs them **in the same micropip call**
as pySigma and its pipelines, then removes the temporary copies. This works the
same in Node, browsers and workers, without a wheel CDN.

## Pure-Python backends not on PyPI yet

| Wheel | Source |
| --- | --- |
| `pysigma_backend_cloudflare-0.1.0-py3-none-any.whl` | [sifex/pySigma-backend-cloudflare](https://github.com/sifex/pySigma-backend-cloudflare) at `7b26cc4` |

The engine installs these from the bundled wheel when a target's requirement
matches (`BUNDLED_BACKEND_WHEELS` in `native-packages.ts`). The build is
reproducible (SHA-256 `2bf98f17b4b75cc298965e2077ff8c70bfbebc915d0a8cf2fd24e6204dbef456`):

```sh
git clone https://github.com/sifex/pySigma-backend-cloudflare && cd pySigma-backend-cloudflare
git checkout 7b26cc4 && pip wheel --no-deps -w ../packages/pysigma-node/src/wheels .
```

Once the backend is published, drop its wheel and entry: micropip then
installs the pinned requirement from PyPI.

## Rebuilding

From the repository root, with [uv](https://docs.astral.sh/uv/) installed:

```sh
uv run --python 3.14 scripts/build-jq-wheel.py        # jq
uv run --python 3.14 scripts/build-native-wheels.py   # google-re2 + PyYAML
bun run build:lib
bun run --cwd packages/pysigma-node test              # includes real-Pyodide tests
```

Both scripts pin pyodide-build 0.39.1, download the matching cross-build
environment and Emscripten SDK, and verify every source: sdists by SHA-256,
git sources by tag **and** commit. Build-time Python deps (pybind11, Cython,
setuptools) are pinned through a constraints file. `PYODIDE_XBUILDENV_PATH`
selects the build cache (default `.jq-xbuildenv/`, gitignored). If
`pyodide.github.io` is unreachable, set `PYODIDE_XBUILDENV_URL` to the
`xbuildenv-<version>.tar.bz2` asset of the Pyodide GitHub release.

### Source changes

Only build-system changes; no library behaviour is altered or mocked.

- **jq** — `setup.py` cross-configures for Emscripten, drops the host pthread
  flag, disables shared libraries and builds only the static libjq target.
- **google-re2** — `setup.py` links RE2 and Abseil statically from a prefix
  (library order from `pkg-config --static --libs re2`, without `-pthread`) and
  compiles as C++17; a `pyproject.toml` declares the pybind11 build dependency.
  Abseil, RE2 and libyaml are built with Pyodide's own compiler flags
  (`-fPIC -fwasm-exceptions -sSUPPORT_LONGJMP=wasm`).
- **PyYAML** — unmodified; built with `PYYAML_FORCE_LIBYAML=1` so the build
  fails rather than silently falling back to the pure-Python loader.

### Checked-in wheel SHA-256

```
551eeb75be91549075115a223144dfbfe67d1b292e25f5bc8815017ce8b00390  jq-1.13.0-cp314-cp314-pyemscripten_2026_0_wasm32.whl
5cf9e77b359f81641e88cc5f4797625627cc80efb59e684d47fda62314468028  google_re2-1.1.20261208-cp314-cp314-pyemscripten_2026_0_wasm32.whl
502f38b12df2138094efaebb7c3bb39a84bb2e884140e1030dffbd4f14686c5e  pyyaml-6.0.5-cp314-cp314-pyemscripten_2026_0_wasm32.whl
```

Builds are not byte-reproducible (archive timestamps), so a rebuild yields
different hashes with identical contents.

## Licences

Third-party notices ship inside each wheel and alongside the package:
`LICENSES.txt` (jq, libjq, Oniguruma) → `dist/JQ-LICENSES.txt`, and
`LICENSES-re2-pyyaml.txt` (RE2, Abseil, pybind11, PyYAML, libyaml) →
`dist/RE2-PYYAML-LICENSES.txt`.

## Verification

`src/pysigma.integration.test.ts` exercises every wheel in a real Pyodide
runtime (jq projections and Oniguruma regexes, RE2 matching/substitution and
backreference rejection, the libyaml `CSafeLoader`) and converts a rule with
**every** default target on its pinned pySigma stack.
