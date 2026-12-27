# -*- mode: python ; coding: utf-8 -*-

from PyInstaller.utils.hooks import collect_submodules
from pathlib import Path
from PyInstaller.building.datastruct import Tree


block_cipher = None

project_root = Path(SPECPATH).resolve()
hidden_imports = (
    collect_submodules("keyring")
    + collect_submodules("pykeepass")
    + collect_submodules("cryptography")
    + collect_submodules("argon2")
)

a = Analysis(
    [str(project_root / "main.py")],
    pathex=[str(project_root)],
    binaries=[],
    datas=[
        (str(project_root / "img"), "img"),
        (str(project_root / "ui" / "assets"), "ui/assets"),
        (str(project_root / "ui" / "theme"), "ui/theme"),
    ],
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "tkinter",
        "matplotlib",
        "numpy",
        "pytest",
        "tests",
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="FortiCoreSentinel",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    icon=str(project_root / "img" / "Mascote-Urso-logo.ico"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    Tree(str(project_root / "img"), prefix="img"),
    Tree(str(project_root / "ui" / "assets"), prefix="ui/assets"),
    Tree(str(project_root / "ui" / "theme"), prefix="ui/theme"),
    strip=False,
    upx=False,
    upx_exclude=[],
    name="FortiCoreSentinel",
)
