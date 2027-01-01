from pathlib import Path

from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import QApplication, QLabel, QCheckBox

from ui.qt.about_page import AboutPage
from ui.qt.vault_page import VaultPage
from utils.version import DISPLAY_VERSION, VERSION
import pytest


@pytest.fixture(scope="module")
def application():
    app = QApplication.instance() or QApplication([])
    yield app


def test_central_version_is_release_version():
    assert VERSION == "1.0.0"
    assert DISPLAY_VERSION == "V 1.0.0"


def test_about_page_contains_real_project_sections(application):
    page = AboutPage()
    labels = " ".join(label.text() for label in page.findChildren(QLabel))
    assert "FortiCore Sentinel" in labels
    assert "Sobre o projeto" in labels
    assert "Funcionalidades" in labels
    assert "Proteção técnica" in labels
    assert "MIT" in labels
    page.close()


def test_global_checkbox_style_and_svg_assets(application):
    from ui.qt.theme_manager import stylesheet_for

    stylesheet = stylesheet_for()
    icon_path = Path(__file__).resolve().parents[1] / "ui" / "assets" / "icons" / "checkbox-check.svg"
    check = QCheckBox("Marcar esta opção")
    check.setChecked(True)
    check.setTristate(True)
    check.setCheckState(check.checkState())
    assert "QCheckBox::indicator" in stylesheet
    assert f'image: url("{icon_path.parent.parent.as_posix()}/icons/checkbox-check.svg");' in stylesheet
    assert "checkbox-partial.svg" in stylesheet
    assert "border-radius: 5px" in stylesheet
    assert icon_path.is_file()
    assert not QPixmap(str(icon_path)).isNull()
    check.close()


def test_no_malformed_p0_words_in_ui_sources():
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[1]
    malformed = (
        "Editarar",
        "Cancelarar",
        "Visualizarificar",
        "Visualizarsão",
    )
    for path in (root / "ui").rglob("*.py"):
        content = path.read_text(encoding="utf-8")
        for word in malformed:
            assert word not in content
