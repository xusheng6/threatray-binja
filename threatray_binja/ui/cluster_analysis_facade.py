from dataclasses import replace
from typing import Collection, List, Optional

from threatray_binja.disassembler.disassembler_api import DisassemblerApi
from threatray_binja.domain.cluster_analysis_settings import ClusterAnalysisSettings
from threatray_binja.domain.function_with_matches import FunctionWithMatches
from threatray_binja.domain.functions_diff_response import FunctionsDiffResponse
from threatray_binja.services.cluster_analysis_ui_facade import ClusterAnalysisUIFacade
from threatray_binja.services.canceled_errors import CanceledError
from threatray_binja.services.color_selector_factory import ColorSelectorFactory
from threatray_binja.services.mediator_for_function_retrohunt import MediatorForFunctionRetrohunt
from threatray_binja.ui import binja_ui
from threatray_binja.ui.address_resolver import AddressResolver
from threatray_binja.ui.components.autoanalysis_warning_box import show_autoanalysis_warning_box
from threatray_binja.ui.components.cluster_analysis_result_view import ClusterAnalysisResultView
from threatray_binja.ui.components.cluster_analysis_settings_box import ClusterAnalysisSettingsBox
from threatray_binja.ui.controllers.cluster_analysis_result_controller import ClusterAnalysisResultController
from threatray_binja.ui.controllers.cluster_analysis_settings_controller import (
    ClusterAnalysisSettingsController,
)


class ClusterAnalysisBinjaUIFacade(ClusterAnalysisUIFacade):

    def __init__(self, disassembler_api: DisassemblerApi,
                 mediator: MediatorForFunctionRetrohunt,
                 color_selector_factory: ColorSelectorFactory,
                 address_resolver: AddressResolver,
                 bv):
        self.__api = disassembler_api
        self.__mediator = mediator
        self.__color_selector_factory = color_selector_factory
        self.__address_resolver = address_resolver
        self.__bv = bv

    def resolve_to_local_addresses(self, result: FunctionsDiffResponse) -> FunctionsDiffResponse:
        # Even though FunctionsDiffResponse contains the size, we read it from the
        # disassembler since it is optional in the API response and might be missing.
        functions: List[FunctionWithMatches] = []
        for function in result.functions:
            local_address = self.__address_resolver.to_ida_address(function.address, function.address_offset)
            native_func = self.__api.get_function(local_address)
            functions.append(replace(function,
                                     address=local_address,
                                     size=native_func.total_bytes if native_func else 0,
                                     name=self.__api.get_function_name(local_address)))
        return replace(result, functions=tuple(functions))

    def get_settings(self, hash_values: Optional[Collection[str]]) -> ClusterAnalysisSettings:
        def _show():
            controller = ClusterAnalysisSettingsController(hash_values)
            box = ClusterAnalysisSettingsBox(controller)
            box.exec()
            if box.canceled:
                return None
            return box.settings

        settings = binja_ui.run_on_main_thread(_show)
        if settings is None:
            raise CanceledError
        return settings

    def show_result(self, result: FunctionsDiffResponse):
        def _show():
            controller = ClusterAnalysisResultController(result, self.__mediator, self.__color_selector_factory)
            view = ClusterAnalysisResultView(
                controller,
                navigator=lambda address: binja_ui.navigate_to_address(self.__bv, int(address)))
            binja_ui.open_result_pane(view, 'Threatray Find Function Clusters')

        binja_ui.run_on_main_thread(_show)

    def show_message_box(self, header: str, message: str):
        binja_ui.show_message_box_main_thread(header, message)

    def show_wait_box(self, message: str):
        self.__api.show_wait_box(message)

    def hide_wait_box(self):
        self.__api.hide_wait_box()

    def get_hash_sha256_of_input_file(self) -> str:
        return self.__api.get_hash_sha256_of_input_file()

    def ask_for_retry_when_no_benign_code_and_no_query_functions_were_found(self) -> bool:
        return bool(binja_ui.ask_yes_no_main_thread(
            title='No Query Functions Found',
            text='No query functions were found. Would you like\n'
                 'to rerun the query and include benign code?'))

    def ask_for_retry_when_no_benign_code_and_no_matches_were_found(self) -> bool:
        return bool(binja_ui.ask_yes_no_main_thread(
            title='No Matches Found',
            text='No matches were found. Would you like to\n'
                 'rerun the query and include benign code?'))

    def show_autoanalysis_warning_if_necessary(self) -> None:
        if self.__api.is_auto_analysis_running():
            show_autoanalysis_warning_box()
