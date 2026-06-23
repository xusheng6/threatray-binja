from dataclasses import replace
from typing import Callable, List, Optional

from threatray_binja.disassembler.disassembler_api import DisassemblerApi
from threatray_binja.domain.address import Address
from threatray_binja.domain.functions_code_detections.functions_code_detections_result import (
    FunctionsCodeDetectionsResult,
)
from threatray_binja.domain.functions_code_detections.functions_code_detections_settings import (
    FunctionsCodeDetectionsSettings,
)
from threatray_binja.domain.native_function import NativeFunction
from threatray_binja.services.color_selector_factory import ColorSelectorFactory
from threatray_binja.services.canceled_errors import CanceledError
from threatray_binja.services.functions_code_detections_ui_facade import FunctionsCodeDetectionsUIFacade
from threatray_binja.services.mediator_for_function_retrohunt import MediatorForFunctionRetrohunt
from threatray_binja.services.threatray_api import ThreatrayApi
from threatray_binja.ui import binja_ui
from threatray_binja.ui.address_resolver import AddressResolver
from threatray_binja.ui.components.autoanalysis_warning_box import show_autoanalysis_warning_box
from threatray_binja.ui.components.functions_code_detections_result_view import (
    FunctionsCodeDetectionsResultView,
)
from threatray_binja.ui.components.functions_code_detections_settings_box import (
    FunctionsCodeDetectionsSettingsBox,
)
from threatray_binja.ui.controllers.functions_code_detections.functions_code_detections_result_controller import (
    FunctionsCodeDetectionsResultController,
)
from threatray_binja.ui.controllers.functions_code_detections.functions_code_detections_settings_controller import (
    FunctionsCodeDetectionsSettingsController,
)


class FunctionsCodeDetectionsBinjaUIFacade(FunctionsCodeDetectionsUIFacade):
    """Binary Ninja implementation of the Attribute Functions UI facade.

    Disassembler operations delegate to :class:`DisassemblerApi`; all Qt
    interactions are marshaled to the UI thread (the service runs in a background
    task).
    """

    def __init__(self, disassembler_api: DisassemblerApi,
                 threatray_api: ThreatrayApi,
                 color_selector_factory: ColorSelectorFactory,
                 mediator: MediatorForFunctionRetrohunt,
                 address_resolver: AddressResolver,
                 bv):
        self.__api = disassembler_api
        self.__threatray_api = threatray_api
        self.__color_selector_factory = color_selector_factory
        self.__mediator = mediator
        self.__address_resolver = address_resolver
        self.__bv = bv

    def resolve_to_local_addresses(
            self,
            results: List[FunctionsCodeDetectionsResult]
    ) -> List[FunctionsCodeDetectionsResult]:
        return [
            replace(r, address=self.__address_resolver.to_ida_address(r.address, r.address_offset))
            for r in results
        ]

    def get_settings(self, settings: FunctionsCodeDetectionsSettings) -> FunctionsCodeDetectionsSettings:
        def _show():
            controller = FunctionsCodeDetectionsSettingsController(settings)
            box = FunctionsCodeDetectionsSettingsBox(controller)
            box.exec()
            if box.canceled:
                return None
            return controller.collect_settings()

        result = binja_ui.run_on_main_thread(_show)
        if result is None:
            raise CanceledError
        return result

    def show_result(self, result: List[FunctionsCodeDetectionsResult],
                    update_setting_callback: Callable[[List[FunctionsCodeDetectionsResult]], None]):
        def _show():
            controller = FunctionsCodeDetectionsResultController(result, self.__threatray_api,
                                                                 self.__color_selector_factory,
                                                                 self.__mediator)
            view = FunctionsCodeDetectionsResultView(
                controller, update_setting_callback,
                navigator=lambda address: binja_ui.navigate_to_address(self.__bv, int(address)))
            binja_ui.open_result_pane(view, 'Threatray Attribute Functions')

        binja_ui.run_on_main_thread(_show)

    def show_message_box(self, header: str, message: str):
        binja_ui.show_message_box_main_thread(header, message)

    def show_wait_box(self, message: str):
        self.__api.show_wait_box(message)

    def hide_wait_box(self):
        self.__api.hide_wait_box()

    def get_function(self, address: Address) -> Optional[NativeFunction]:
        return self.__api.get_function(address)

    def get_function_name(self, address: Address) -> str:
        return self.__api.get_function_name(address)

    def set_function_name(self, address: Address, name: str):
        self.__api.set_function_name(address, name)

    def get_function_comment(self, function: NativeFunction) -> str:
        return self.__api.get_function_comment(function)

    def set_function_comment(self, function: NativeFunction, comment: str):
        return self.__api.set_function_comment(function, comment)

    def set_function_color(self, address: Address, color: int):
        self.__api.set_function_color(address, color)

    def set_xref_color(self, address: Address, color: int):
        self.__api.set_xref_color(address, color)

    def get_default_color(self) -> int:
        return self.__api.get_default_color()

    def get_hash_sha256_of_input_file(self) -> str:
        return self.__api.get_hash_sha256_of_input_file()

    def show_autoanalysis_warning_if_necessary(self) -> None:
        if self.__api.is_auto_analysis_running():
            show_autoanalysis_warning_box()
