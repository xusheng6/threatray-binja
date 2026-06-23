"""Smoke tests that the three PySide6 result views build without error.

These exercise the ported view widgets end to end (layout, table model, sliders,
context-menu wiring) using the same fixtures as the controller tests, catching
PyQt5->PySide6 porting mistakes (enum scoping, QAction/QShortcut module moves)
that pure-logic tests cannot. They require a QApplication; an offscreen one is
created for the test session.
"""
import unittest
from unittest.mock import MagicMock

from PySide6.QtWidgets import QApplication

from tests.helpers.mock_ida_api import MockIdaApi
from tests.helpers.mock_threatray_api import MockThreatrayApi
from tests.unit.controllers.test_cluster_analysis_result_controller import RESULT as CLUSTER_RESULT
from tests.unit.controllers.test_function_retrohunt_result_controller import (
    RESULT as RETROHUNT_REGION,
    SELECTED_FUNCTION_ADDRESSES,
)
from tests.unit.controllers.test_functions_code_detections_result_controller import RESULT as CODE_DETECTIONS_RESULT
from threatray_binja.services.color_selector_factory import ColorSelectorFactory
from threatray_binja.ui.components.cluster_analysis_result_view import ClusterAnalysisResultView
from threatray_binja.ui.components.function_retrohunt_result_view import FunctionRetrohuntResultView
from threatray_binja.ui.components.functions_code_detections_result_view import (
    FunctionsCodeDetectionsResultView,
)
from threatray_binja.ui.controllers.cluster_analysis_result_controller import ClusterAnalysisResultController
from threatray_binja.ui.controllers.function_retrohunt_result_controller import (
    FunctionRetrohuntResultController,
)
from threatray_binja.ui.controllers.functions_code_detections.functions_code_detections_result_controller import (
    FunctionsCodeDetectionsResultController,
)

_app = QApplication.instance() or QApplication([])


def _color_factory() -> ColorSelectorFactory:
    return ColorSelectorFactory(MockIdaApi())


class TestResultViewsSmoke(unittest.TestCase):
    def test_cluster_analysis_result_view_builds(self):
        controller = ClusterAnalysisResultController(CLUSTER_RESULT, MagicMock(), _color_factory())
        view = ClusterAnalysisResultView(controller, navigator=lambda _addr: None)
        self.assertGreater(view.table.model().columnCount(), 0)

    def test_function_retrohunt_result_view_builds(self):
        controller = FunctionRetrohuntResultController(
            selected_function_addresses=SELECTED_FUNCTION_ADDRESSES,
            result=[RETROHUNT_REGION],
            threatray_api=MockThreatrayApi(),
            color_selector_factory=_color_factory(),
            mediator=MagicMock())
        view = FunctionRetrohuntResultView(controller)
        self.assertGreater(view.table.model().columnCount(), 0)

    def test_functions_code_detections_result_view_builds(self):
        controller = FunctionsCodeDetectionsResultController(
            result=CODE_DETECTIONS_RESULT,
            threatray_api=MockThreatrayApi(),
            color_selector_factory=_color_factory(),
            mediator=MagicMock())
        view = FunctionsCodeDetectionsResultView(controller,
                                                 update_setting_callback=lambda _result: None,
                                                 navigator=lambda _addr: None)
        self.assertGreater(view.table.model().columnCount(), 0)


if __name__ == '__main__':
    unittest.main()
