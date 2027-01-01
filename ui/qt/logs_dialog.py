from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QTextEdit,
    QVBoxLayout,
)

from ui.assets.icons import phosphor_icon
from ui.theme.tokens import COLORS
from ui.widgets.animated import AnimatedButton
from utils.system_logger import system_logger


class LogsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Logs do Sistema")
        self.resize(820, 560)
        layout = QVBoxLayout(self)
        warning = QLabel(
            "Os logs são armazenados fora do cofre. Evite compartilhá-los publicamente "
            "porque podem conter detalhes sobre este computador."
        )
        warning.setWordWrap(True)
        warning.setObjectName("mutedText")
        layout.addWidget(warning)

        filters = QHBoxLayout()
        self.level_filter = QComboBox()
        self.level_filter.addItems(["Todos", "Informação", "Avisos", "Erros", "Críticos"])
        self.level_filter.currentTextChanged.connect(lambda _value: self.refresh())
        filters.addWidget(QLabel("Nível:"))
        filters.addWidget(self.level_filter)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Pesquisar mensagens...")
        self.search.textChanged.connect(lambda _value: self.refresh())
        filters.addWidget(self.search, 1)
        layout.addLayout(filters)

        self.records = QTextEdit()
        self.records.setReadOnly(True)
        layout.addWidget(self.records, 1)

        actions = QHBoxLayout()
        copy_button = AnimatedButton("Copiar registros")
        copy_button.clicked.connect(self.copy_selected)
        export_button = AnimatedButton("Exportar logs")
        export_button.clicked.connect(self.export)
        refresh_button = AnimatedButton("Atualizar")
        refresh_button.clicked.connect(self.refresh)
        clear_button = AnimatedButton("Limpar filtro")
        clear_button.clicked.connect(self.clear_filter)
        actions.addWidget(copy_button)
        actions.addWidget(export_button)
        actions.addWidget(refresh_button)
        actions.addWidget(clear_button)
        actions.addStretch(1)
        layout.addLayout(actions)
        self.refresh()

    def refresh(self):
        records = system_logger.read_records(
            self.level_filter.currentText(),
            self.search.text(),
        )
        self.records.setPlainText("\n".join(reversed(records)))

    def clear_filter(self):
        self.search.clear()
        self.level_filter.setCurrentText("Todos")

    def copy_selected(self):
        selected = self.records.textCursor().selectedText()
        text = selected or self.records.toPlainText()
        QApplication.clipboard().setText(text)

    def export(self):
        from PySide6.QtWidgets import QFileDialog

        path, _filter = QFileDialog.getSaveFileName(
            self,
            "Exportar logs",
            "forticore-logs.txt",
            "Texto (*.txt);;Log (*.log)",
        )
        if not path:
            return
        try:
            system_logger.export(path)
            QMessageBox.information(
                self,
                "Logs exportados",
                "Os registros foram exportados sem informações sensíveis conhecidas.",
            )
        except OSError as error:
            QMessageBox.critical(self, "Falha na exportação", str(error))
