#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a Termux-native compiled CRAFTLAND project into a separate folder.

Integrated adaptation of `encrypt.py` for the CRAFTLAND project:

  * compiles app.py / main.py and the modules they import
    (constants, protocol, og_profiles, og_profiles_v2) with Cython,
  * ships thin `app.py` / `main.py` launchers + an integrity guard,
  * removes the web-host system completely (ui_server.py, index.html,
    maps.html, start.sh, run_ui.bat are never compiled or copied),
  * keeps only the data files the terminal launchers need,
  * optionally writes a deterministic zip for distribution.

This is compilation/obfuscation, not unbreakable encryption. The source
project is never modified; everything is written to `--output` and a
temporary build folder.

Usage (inside Termux / this Android Python environment):

    python3 encrypt_craftland.py --source /path/to/CRAFTLAND_FIX \
        --output ~/projects/craftland_termux_turbo/CRAFTLAND_TERMUX \
        --zip ~/projects/craftland_termux_turbo/CRAFTLAND_TERMUX_TURBO.zip

Run it from a copy of the project; no original file is touched.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import tempfile

ROOT = Path(__file__).resolve().parent
DEFAULT_OUTPUT = ROOT / 'CRAFTLAND_TERMUX'

TERMUX_PREFIX = Path(os.environ.get('PREFIX')
                    or '/data/data/com.termux/files/usr').resolve()
TERMUX_HOME = Path(os.environ.get('HOME')
                   or '/data/data/com.termux/files/home').resolve()

# Project files that must exist in the source.
REQUIRED = ('app.py', 'main.py', 'constants.py', 'protocol.py',
            'og_profiles.py', 'og_profiles_v2.py', 'requirements.txt')

# entry source -> (compiled module file, import name, launcher title)
ENTRIES = (
    ('app.py', 'cl_app.py', 'cl_app', 'Bulk launcher (app.py)'),
    ('main.py', 'cl_main.py', 'cl_main', 'Single launcher (main.py)'),
)

# Modules imported at runtime by app.py / main.py / protocol.py.
EXTRA_MODULES = ('constants.py', 'protocol.py', 'og_profiles.py',
                 'og_profiles_v2.py')

# Terminal-only payload. No web-host files, no web UI state.
DATA_FILES = ('accounts.json', 'accounts.example.json', 'banned_uids.json',
              'likes_stats.json', 'proxies.txt', 'proxies.txt.example',
              'requirements.txt')

WEB_FILES = ('ui_server.py', 'index.html', 'maps.html',
             'maps_progress.json', 'start.sh', 'run_ui.bat', 'README_UI.md')

EXCLUDED_DIRS = {'encrypted', '__pycache__', 'tests', '.git', '.venv',
                 'venv', 'build', 'dist', 'node_modules', 'work'}


def in_directory(path, directory):
    try:
        Path(path).resolve().relative_to(Path(directory).resolve())
        return True
    except ValueError:
        return False


def require_termux():
    prefix = os.environ.get('PREFIX', '')
    if not prefix or Path(prefix).resolve() != TERMUX_PREFIX:
        raise RuntimeError('Termux is required. Open the Termux app and run '
                           'this script there.')
    if not (os.path.exists('/system/bin/linker64')
            and os.path.exists('/system/build.prop')):
        raise RuntimeError('Android Termux is required (no linker64).')


def install_build_tools():
    if not shutil.which('clang'):
        raise RuntimeError('A native compiler is required. In Termux run: '
                           'pkg install clang python')
    missing = [m for m in ('Cython', 'setuptools')
               if importlib.util.find_spec(m) is None]
    if missing:
        print('Installing build tools:', ', '.join(missing), flush=True)
        subprocess.run([sys.executable, '-m', 'pip', 'install',
                        'Cython', 'setuptools'], check=True)


# Runtime guard shipped with the compiled build. It is a speed bump, not
# tamper-proof DRM: it checks the Termux/Android environment, that the folder
# lives in Termux private home, the compiled-module checksums and the pip
# requirements.
GUARD = r'''"""Checks for the compiled CRAFTLAND Termux distribution; not tamper-proof."""
import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
HOME = Path(os.environ.get('HOME') or '/data/data/com.termux/files/home').resolve()
MODULES = {'requests': 'requests', 'urllib3': 'urllib3',
           'pycryptodome': 'Crypto', 'PySocks': 'socks'}


def _termux_only():
    prefix = os.environ.get('PREFIX', '') or ''
    linkage = (os.path.exists('/system/bin/linker64')
               and os.path.exists('/system/build.prop'))
    termux = (
        bool(os.environ.get('TERMUX_VERSION'))
        or '/data/data/com.termux/' in prefix
        or (prefix.endswith('/files/usr')
            and (prefix.startswith('/data/data/')
                 or prefix.startswith('/data/user/0/')))
        or os.path.isdir('/data/data/com.termux/files/usr')
    )
    if not (linkage and termux):
        raise RuntimeError('This build is Termux-only (Android aarch64). '
                           'Ubuntu/VPS/PC is not supported.')


def verify():
    _termux_only()
    try:
        ROOT.relative_to(HOME)
    except ValueError:
        raise RuntimeError('Move this folder to Termux private home (~/), '
                           'not shared storage.')
    manifest = json.loads((ROOT / 'manifest.json').read_text(encoding='utf-8'))
    for name, expected in manifest.items():
        path = ROOT / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise RuntimeError('Compiled module missing or modified: ' + name)


def missing_requirements():
    missing = []
    for raw in (ROOT / 'requirements.txt').read_text(encoding='utf-8').splitlines():
        name = raw.strip()
        if not name or name.startswith('#'):
            continue
        if name not in MODULES:
            raise ValueError('Unsupported requirement entry: ' + name)
        try:
            importlib.metadata.version(name)
            spec = importlib.util.find_spec(MODULES[name])
        except (importlib.metadata.PackageNotFoundError, ImportError,
                ModuleNotFoundError, ValueError):
            spec = None
        if spec is None:
            missing.append(name)
    return missing


def ensure_requirements():
    missing = missing_requirements()
    if not missing:
        return
    print('  Missing requirements: ' + ', '.join(missing), flush=True)
    print('  Installing requirements for this Python interpreter...',
          flush=True)
    subprocess.run([sys.executable, '-m', 'pip', 'install', '-r',
                    str(ROOT / 'requirements.txt')], check=True)
    importlib.invalidate_caches()
    missing = missing_requirements()
    if missing:
        raise RuntimeError('Requirements still unavailable after '
                           'installation: ' + ', '.join(missing))
'''


def launcher_text(mod, title):
    return f'''#!/usr/bin/env python3
"""{title} launcher - compiled Termux build (core is native code)."""
import sys
try:
    from cl_guard import verify, ensure_requirements
    verify()
    ensure_requirements()
    import {mod} as _core
except Exception as _e:
    sys.stderr.write("\\n[LOCKED] CRAFTLAND core failed to load: %s\\n" % (_e,))
    sys.stderr.write("[LOCKED] Termux aarch64 with Python "
                     "{sys.version_info.major}.{sys.version_info.minor} is required.\\n")
    raise SystemExit(1)
if __name__ == "__main__":
    try:
        raise SystemExit(_core.main())
    except KeyboardInterrupt:
        print("\\n[i] interrupted")
'''


README = '''# CRAFTLAND TERMUX - Compiled Build (No Web Host)

Ye build sirf **Termux (Android aarch64)** ke liye hai. Web server / UI
(`ui_server.py`, `index.html`, `maps.html`, browser login) kuch bhi nahi hai.
Core Python modules Cython se native `.so` machine code me compile hain.

## Run (Termux)
```bash
pkg update -y
pkg install -y python clang
pip install -r requirements.txt
cd CRAFTLAND_TERMUX
python app.py     # bulk launcher
python main.py    # single account launcher
```

## Files
- `app.py` / `main.py` - chhote launchers (logic compiled `.so` me hai)
- `*.so` - compiled native modules
- `cl_guard.py` - Termux/path/checksum/requirements guard
- `manifest.json` - compiled module SHA256
- `accounts.json`, `banned_uids.json`, `likes_stats.json`, `proxies.txt`
- `requirements.txt` - pip dependencies

## Notes
- Web control panel, HTTP API aur maps web page sab remove hain.
- Ye build Android aarch64 / Python 3.14 ke liye compiled hai.
  Ubuntu VPS / PC par load nahi hoga.
- Compilation obfuscation hai, unbreakable encryption nahi.
'''


def copy_data(source, destination):
    copied = []
    for name in DATA_FILES:
        src = source / name
        if src.is_file():
            shutil.copy2(src, destination / name)
            copied.append(name)
    return copied


def build(source, output, zip_path=None, force=False):
    source = Path(source).resolve()
    output = Path(output).resolve()

    require_termux()
    for filename in REQUIRED:
        if not (source / filename).is_file():
            raise RuntimeError('Project file missing: ' + filename)
    if output.exists():
        if not force:
            raise RuntimeError(str(output) + ' already exists. Rename/remove it '
                               'yourself or pass --force (it may contain '
                               'account data).')
        shutil.rmtree(output)
    if not in_directory(output, TERMUX_HOME):
        raise RuntimeError('Build output must be inside Termux private home '
                           '(~), not shared storage.')
    install_build_tools()
    output.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix='.craftland-compile-',
                                     dir=str(output.parent)) as tmp:
        work = Path(tmp) / 'work'
        stage = Path(tmp) / 'result'
        work.mkdir()
        stage.mkdir()

        # app.py / main.py are compiled under private names; thin launchers
        # with the public names are generated afterwards.
        for src_name, mod_name, _import, _title in ENTRIES:
            shutil.copy2(source / src_name, work / mod_name)
        for name in EXTRA_MODULES:
            shutil.copy2(source / name, work / name)

        names = sorted(p.stem for p in work.glob('*.py'))
        (work / 'setup_build.py').write_text(
            'from setuptools import setup, Extension\n'
            'from Cython.Build import cythonize\n'
            f'names = {names!r}\n'
            'if __name__ == "__main__":\n'
            '    setup(name="craftland-compiled", ext_modules=cythonize(\n'
            '        [Extension(n, [n + ".py"]) for n in names],\n'
            '        compiler_directives={"language_level": 3},\n'
            '        nthreads=0))\n', encoding='utf-8')
        print(f'Compiling {len(names)} module(s): {", ".join(names)}',
              flush=True)
        print('This may take several minutes...', flush=True)
        subprocess.run([sys.executable, 'setup_build.py', 'build_ext',
                        '--inplace'], cwd=work, check=True)
        suffix = sysconfig.get_config_var('EXT_SUFFIX')
        if not suffix:
            raise RuntimeError('Could not determine the extension suffix.')

        strip_bin = shutil.which('strip')
        manifest = {}
        for name in names:
            compiled = work / (name + suffix)
            if not compiled.is_file():
                raise RuntimeError('Expected compiled module missing: '
                                   + compiled.name)
            if strip_bin:
                # Drop local symbols/docstrings metadata for obfuscation;
                # dynamic symbols needed for import are kept.
                subprocess.run([strip_bin, '--strip-all', str(compiled)],
                               check=False)
            shutil.copy2(compiled, stage / compiled.name)
            manifest[compiled.name] = hashlib.sha256(
                compiled.read_bytes()).hexdigest()

        copied = copy_data(source, stage)
        (stage / 'cl_guard.py').write_text(GUARD, encoding='utf-8')
        for _src, _mod_file, import_name, title in ENTRIES:
            launcher = 'app.py' if import_name == 'cl_app' else 'main.py'
            path = stage / launcher
            path.write_text(launcher_text(import_name, title),
                            encoding='utf-8')
            os.chmod(path, 0o755)
        (stage / 'manifest.json').write_text(
            json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
        (stage / 'README_TERMUX.md').write_text(README, encoding='utf-8')

        stage.rename(output)

    print('\nBuild folder:', output, flush=True)
    print('Files:', ', '.join(sorted(p.name for p in output.iterdir())),
          flush=True)

    if zip_path:
        zip_path = Path(zip_path).resolve()
        zip_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_zip = zip_path.with_name(zip_path.name + '.tmp')
        import zipfile
        with zipfile.ZipFile(tmp_zip, 'w', zipfile.ZIP_DEFLATED,
                             compresslevel=9) as z:
            for full in sorted(output.iterdir()):
                if not full.is_file():
                    continue
                zi = zipfile.ZipInfo('CRAFTLAND_TERMUX/' + full.name,
                                     date_time=(2026, 12, 22, 19, 30, 0))
                zi.compress_type = zipfile.ZIP_DEFLATED
                mode = 0o755 if full.name in ('app.py', 'main.py') else 0o644
                zi.external_attr = (0o100000 | mode) << 16
                zi.flag_bits |= 0x800
                z.writestr(zi, full.read_bytes())
        os.replace(tmp_zip, zip_path)
        digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        print('ZIP:', zip_path, zip_path.stat().st_size, 'bytes',
              flush=True)
        print('SHA256:', digest, flush=True)

    print('\nRun: cd "' + str(output) + '" && python app.py', flush=True)
    return output


def main(argv=None):
    ap = argparse.ArgumentParser(
        description='Compile CRAFTLAND for Termux (no web host) into a '
                    'separate folder.')
    ap.add_argument('--source', default=str(ROOT),
                    help='CRAFTLAND source folder (default: script folder)')
    ap.add_argument('--output', default=str(DEFAULT_OUTPUT),
                    help='build output folder (must be inside Termux home)')
    ap.add_argument('--zip', default=None,
                    help='optional zip path for the finished build')
    ap.add_argument('--force', action='store_true',
                    help='replace --output if it already exists')
    args = ap.parse_args(argv)
    try:
        build(args.source, args.output, args.zip, force=args.force)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print('\nBuild failed:', exc, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
