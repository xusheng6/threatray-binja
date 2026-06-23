from PySide6 import QtWidgets
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QDialogButtonBox

from threatray_binja.domain.cluster_analysis_settings import ClusterAnalysisSettings
from threatray_binja.services.validation_error import ValidationError
from threatray_binja.ui.controllers.cluster_analysis_settings_controller import (
    MAX_TARGET_FILES,
    ClusterAnalysisSettingsController,
)


class ClusterAnalysisSettingsBox(QDialog):
    """Find Function Clusters settings dialog (PySide6 replacement for the IDA Form).

    Lets the user enter target file hashes (one per line) and toggle whether benign
    code is excluded. Validation reuses :class:`ClusterAnalysisSettingsController`.
    """

    def __init__(self, controller: ClusterAnalysisSettingsController, parent=None):
        super().__init__(parent)
        self.canceled: bool = False
        self.__controller = controller
        self.__setup_ui()
        self.setMinimumWidth(500)

    def __setup_ui(self):
        self.setWindowTitle('Find Function Clusters Settings')
        layout = QtWidgets.QVBoxLayout(self)

        info = QtWidgets.QLabel(
            'Enter the hash values (SHA-256, SHA-1, or MD5) of the files to be used for clustering.\n'
            f'Provide one hash per line, up to a maximum of {MAX_TARGET_FILES} files.')
        info.setWordWrap(True)
        layout.addWidget(info)

        self.__hashes_input = QtWidgets.QPlainTextEdit()
        self.__hashes_input.setPlainText(
            '\n'.join(file.hash for file in self.__controller.settings.target_files))
        layout.addWidget(self.__hashes_input)

        self.__exclude_benign_checkbox = QtWidgets.QCheckBox('Exclude benign code')
        self.__exclude_benign_checkbox.setChecked(True)
        layout.addWidget(self.__exclude_benign_checkbox)

        self.__message_label = QtWidgets.QLabel('')
        self.__message_label.setWordWrap(True)
        self.__message_label.setStyleSheet('color: #d9534f;')  # error red
        self.__message_label.setVisible(False)
        layout.addWidget(self.__message_label)

        self.button_box = QtWidgets.QDialogButtonBox()
        self.button_box.setOrientation(Qt.Orientation.Horizontal)
        self.button_box.setStandardButtons(
            QDialogButtonBox.StandardButton.Cancel | QDialogButtonBox.StandardButton.Ok)
        self.button_box.button(QDialogButtonBox.StandardButton.Ok).setText('Select')
        layout.addWidget(self.button_box)

        self.button_box.accepted.connect(self.__accepted)
        self.button_box.rejected.connect(self.__rejected)

    def __accepted(self):
        try:
            self.__controller.validate(self.__hashes_input.toPlainText(),
                                       self.__exclude_benign_checkbox.isChecked())
        except ValidationError as e:
            self.__message_label.setText(str(e))
            self.__message_label.setVisible(True)
            return  # keep dialog open so the user can fix the input
        self.accept()

    def __rejected(self):
        self.canceled = True
        self.reject()

    @property
    def settings(self) -> ClusterAnalysisSettings:
        return self.__controller.settings
