from PySide6 import QtWidgets
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QDialogButtonBox

from threatray_binja.services.validation_error import ValidationError
from threatray_binja.ui.controllers.function_retrohunt_threshold_controller import (
    FunctionRetrohuntThresholdController,
)


class FunctionRetrohuntThresholdBox(QDialog):
    """Retrohunt threshold dialog (PySide6 replacement for the IDA Form).

    Lets the user choose how many of the selected functions must match a file for
    it to be reported. Validation/clamping reuses
    :class:`FunctionRetrohuntThresholdController`.
    """

    def __init__(self, controller: FunctionRetrohuntThresholdController, parent=None):
        super().__init__(parent)
        self.canceled: bool = False
        self.__controller = controller
        self.__setup_ui()

    def __setup_ui(self):
        self.setWindowTitle('Retrohunt Functions Settings')
        layout = QtWidgets.QVBoxLayout(self)

        label = QtWidgets.QLabel('Number of functions to match:')
        label.setWordWrap(True)
        layout.addWidget(label)

        self.__spin_box = QtWidgets.QSpinBox()
        self.__spin_box.setMinimum(1)
        self.__spin_box.setMaximum(max(1, self.__controller.number_of_input_functions))
        self.__spin_box.setValue(self.__controller.threshold)
        self.__spin_box.setEnabled(self.__controller.is_threshold_editable)
        layout.addWidget(self.__spin_box)

        self.__message_label = QtWidgets.QLabel('')
        self.__message_label.setWordWrap(True)
        self.__message_label.setStyleSheet('color: #d9534f;')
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
            self.__controller.threshold = self.__spin_box.value()
        except ValidationError as e:
            self.__message_label.setText(str(e))
            self.__message_label.setVisible(True)
            self.__spin_box.setValue(self.__controller.threshold)
            return
        self.accept()

    def __rejected(self):
        self.canceled = True
        self.reject()

    @property
    def threshold(self) -> int:
        return self.__controller.threshold
