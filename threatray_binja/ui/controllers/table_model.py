from typing import Generic

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QColor, QFont

from threatray_binja.ui.controllers.table_controller import TableController
from threatray_binja.ui.controllers.table_row_data import T


class TableModel(QAbstractTableModel, Generic[T]):
    def __init__(self, controller: TableController):
        QAbstractTableModel.__init__(self)
        self.__controller = controller

    # pylint: disable=invalid-name,unused-argument
    def rowCount(self, parent=QModelIndex()):
        return len(self.__controller.data)

    # pylint: disable=invalid-name,unused-argument
    def columnCount(self, parent=QModelIndex()):
        return len(self.__controller.header)

    # pylint: disable=invalid-name
    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole):
        if role != Qt.ItemDataRole.DisplayRole:
            return None

        if orientation == Qt.Orientation.Horizontal:
            return self.__controller.header[section]
        else:  # Qt.Orientation.Vertical
            return f"{section + 1}"  # start row index at 1

    def data(self, index: QModelIndex, role=Qt.ItemDataRole.DisplayRole):
        column = index.column()
        row = index.row()

        if role == Qt.ItemDataRole.DisplayRole:
            return self.__controller.data[row].display_values[column]
        elif role == Qt.ItemDataRole.TextAlignmentRole:
            return int(Qt.AlignmentFlag.AlignLeft)
        elif role == Qt.ItemDataRole.ForegroundRole:
            color = self.__controller.get_text_color(column)
            if color:
                return QColor(color)
        elif role == Qt.ItemDataRole.ToolTipRole:
            return self.__controller.get_tooltip(column)
        elif role == Qt.ItemDataRole.FontRole:
            font = self.__controller.get_font(column)
            if font:
                return QFont(font)
        return None

    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder):
        self.beginResetModel()
        reverse = order == Qt.SortOrder.DescendingOrder
        self.__controller.sort(column, reverse)
        self.endResetModel()

    def filter(self, filter_text: str):
        self.beginResetModel()
        self.__controller.filter(filter_text)
        self.endResetModel()
