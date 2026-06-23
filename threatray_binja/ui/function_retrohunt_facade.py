from dataclasses import replace
from typing import List, Tuple

from threatray_binja.disassembler.disassembler_api import DisassemblerApi
from threatray_binja.domain.address import Address
from threatray_binja.domain.function import Function
from threatray_binja.domain.function_retrohunt.function_retrohunt_code_region_with_addresses import (
    FunctionRetrohuntCodeRegionWithAddresses,
)
from threatray_binja.services.color_selector_factory import ColorSelectorFactory
from threatray_binja.services.canceled_errors import CanceledError
from threatray_binja.services.function_retrohunt_ui_facade import FunctionRetrohuntUIFacade
from threatray_binja.services.mediator_for_cluster_analysis import MediatorForClusterAnalysis
from threatray_binja.services.threatray_api import ThreatrayApi
from threatray_binja.ui import binja_ui
from threatray_binja.ui.address_resolver import AddressResolver
from threatray_binja.ui.components.autoanalysis_warning_box import show_autoanalysis_warning_box
from threatray_binja.ui.components.function_retrohunt_result_view import FunctionRetrohuntResultView
from threatray_binja.ui.components.function_retrohunt_threshold_box import FunctionRetrohuntThresholdBox
from threatray_binja.ui.controllers.function_retrohunt_result_controller import (
    FunctionRetrohuntResultController,
)
from threatray_binja.ui.controllers.function_retrohunt_threshold_controller import (
    FunctionRetrohuntThresholdController,
)


class FunctionRetrohuntBinjaUIFacade(FunctionRetrohuntUIFacade):
    def __init__(self, disassembler_api: DisassemblerApi,
                 threatray_api: ThreatrayApi,
                 color_selector_factory: ColorSelectorFactory,
                 mediator: MediatorForClusterAnalysis,
                 address_resolver: AddressResolver,
                 bv):
        self.__api = disassembler_api
        self.__threatray_api = threatray_api
        self.__color_selector_factory = color_selector_factory
        self.__mediator = mediator
        self.__address_resolver = address_resolver
        self.__bv = bv

    def match_local_to_backend(
        self,
        local_addresses: List[Address],
        backend_functions: Tuple[Function, ...]
    ) -> List[Function]:
        return self.__address_resolver.match_local_to_backend(local_addresses, backend_functions)

    def resolve_to_local_addresses(
        self,
        results: List[FunctionRetrohuntCodeRegionWithAddresses]
    ) -> List[FunctionRetrohuntCodeRegionWithAddresses]:
        return [
            replace(r, matching_input_functions=tuple(
                replace(f, address=self.__address_resolver.to_ida_address(f.address, f.address_offset))
                for f in r.matching_input_functions
            ))
            for r in results
        ]

    def get_threshold(self, number_of_input_functions: int,
                      number_of_selected_functions: int) -> int:
        controller = FunctionRetrohuntThresholdController(number_of_input_functions, number_of_selected_functions)
        if controller.should_show_dialog():
            def _show():
                box = FunctionRetrohuntThresholdBox(controller)
                box.exec()
                return not box.canceled

            if not binja_ui.run_on_main_thread(_show):
                raise CanceledError
        return controller.threshold

    def show_result(self, selected_function_addresses: List[Address],
                    result: List[FunctionRetrohuntCodeRegionWithAddresses]):
        def _show():
            controller = FunctionRetrohuntResultController(selected_function_addresses, result,
                                                           self.__threatray_api,
                                                           self.__color_selector_factory, self.__mediator)
            view = FunctionRetrohuntResultView(controller)
            binja_ui.open_result_pane(view, 'Threatray Retrohunt Functions')

        binja_ui.run_on_main_thread(_show)

    def show_message_box(self, header: str, message: str):
        binja_ui.show_message_box_main_thread(header, message)

    def show_input_function_validation_box(self, message: str):
        accepted = binja_ui.ask_yes_no_main_thread('Not all selected functions found', message)
        if not accepted:
            raise CanceledError

    def show_wait_box(self, message: str):
        self.__api.show_wait_box(message)

    def hide_wait_box(self):
        self.__api.hide_wait_box()

    def get_hash_sha256_of_input_file(self) -> str:
        return self.__api.get_hash_sha256_of_input_file()

    def show_autoanalysis_warning_if_necessary(self) -> None:
        if self.__api.is_auto_analysis_running():
            show_autoanalysis_warning_box()
