"""About page for the FortiCore Qt interface."""

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ui.assets.icons import phosphor_icon
from ui.theme.tokens import COLORS
from ui.widgets.mascot_widget import MascotWidget
from utils.version import DISPLAY_VERSION, NAME

FORTICORE_GITHUB = "https://github.com/RIZONCIO/GGS"
FORTICORE_OFFICIAL_SITE = None


class AboutPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        heading_row = QHBoxLayout()
        heading_row.setSpacing(12)
        heading_row.addWidget(MascotWidget("security", size=48, parent=self))
        heading = QLabel("Sobre")
        heading.setObjectName("pageTitle")
        heading_row.addWidget(heading)
        heading_row.addStretch(1)
        layout.addLayout(heading_row)

        card = QFrame()
        card.setObjectName("panelCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 16, 18, 16)
        card_layout.setSpacing(10)

        name = QLabel(NAME)
        name.setObjectName("sectionTitle")
        card_layout.addWidget(name)
        summary = QLabel(
            "Aplicação local para organizar informações pessoais e proteger "
            "senhas, credenciais, arquivos e mídias sob o controle do usuário."
        )
        summary.setWordWrap(True)
        card_layout.addWidget(summary)

        grid = QGridLayout()
        grid.setColumnStretch(1, 1)
        grid.addWidget(QLabel("Versão instalada:"), 0, 0)
        grid.addWidget(QLabel(DISPLAY_VERSION), 0, 1)
        grid.addWidget(QLabel("Licença:"), 2, 0)
        grid.addWidget(QLabel("MIT"), 2, 1)
        card_layout.addLayout(grid)

        sections = (
            (
                "Sobre o projeto",
                "O FortiCore foi criado para ajudar no gerenciamento local de dados "
                "pessoais, sem transformar o usuário em dependente de um serviço externo. "
                "Privacidade significa manter controle sobre os dados armazenados e "
                "reconhecer os limites das proteções oferecidas.",
            ),
            (
                "Funcionalidades",
                "Cofre de senhas, organização de credenciais e arquivos, fotos e mídias "
                "protegidas, gerador de senhas, contatos, autenticação multifator, "
                "auditoria do ambiente, backup criptografado e recuperação.",
            ),
            (
                "Proteção técnica",
                "Os dados podem ser protegidos por criptografia, assinatura de integridade "
                "e autenticação da aplicação. A interface não promete segurança absoluta: "
                "backup, atualizações, proteção da conta Windows e boas práticas continuam "
                "necessários.",
            ),
        )
        for title, detail in sections:
            section = QLabel(title)
            section.setObjectName("sectionTitle")
            card_layout.addWidget(section)
            description = QLabel(detail)
            description.setObjectName("mutedText")
            description.setWordWrap(True)
            card_layout.addWidget(description)

        links = QHBoxLayout()
        github = QPushButton("Abrir repositório no GitHub")
        github.setIcon(phosphor_icon("github-logo", COLORS["primary"]))
        github.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl(FORTICORE_GITHUB))
        )
        links.addWidget(github)

        site = QPushButton("Site oficial — disponível futuramente")
        site.setIcon(phosphor_icon("globe", COLORS["muted"]))
        site.setEnabled(bool(FORTICORE_OFFICIAL_SITE))
        if FORTICORE_OFFICIAL_SITE:
            site.clicked.connect(
                lambda: QDesktopServices.openUrl(QUrl(FORTICORE_OFFICIAL_SITE))
            )
        links.addWidget(site)
        links.addStretch(1)
        card_layout.addLayout(links)
        layout.addWidget(card)
        layout.addStretch(1)
