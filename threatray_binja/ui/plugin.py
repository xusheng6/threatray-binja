"""Plugin wiring, background-task dispatch, and cross-feature mediation.

In IDA the dependency graph is built once with an implicit current database. In
Binary Ninja the ``BinaryView`` is explicit and passed per command, and blocking
the UI thread on network I/O is not acceptable. So:

* A :class:`ThreatrayController` is created per command, bound to the active
  ``BinaryView``. It also acts as the cross-feature *mediator* (so a result table
  can launch a retrohunt / cluster query).
* Every feature workflow runs inside a ``BackgroundTaskThread``; the UI-facade
  implementations marshal all Qt interaction back to the main thread.
"""
from types import SimpleNamespace
from typing import Callable, Collection, Iterable, List, Optional

import binaryninja
from binaryninja.plugin import BackgroundTaskThread

from threatray_binja.api.threatray_api_error import ThreatrayApiError
from threatray_binja.api.threatray_api_impl import ThreatrayApiImpl
from threatray_binja.api.threatray_plugin_setup_error import ThreatrayPluginSetupError
from threatray_binja.disassembler.binja_api_impl import BinjaApiImpl
from threatray_binja.domain.address import Address
from threatray_binja.logger import get_log
from threatray_binja.services.canceled_errors import CanceledError
from threatray_binja.services.cluster_analysis_service import ClusterAnalysisService
from threatray_binja.services.color_selector_factory import ColorSelectorFactory
from threatray_binja.services.function_retrohunt_service import FunctionRetrohuntService
from threatray_binja.services.functions_code_detections_service import FunctionsCodeDetectionsService
from threatray_binja.services.mediator_for_cluster_analysis import MediatorForClusterAnalysis
from threatray_binja.services.mediator_for_function_retrohunt import MediatorForFunctionRetrohunt
from threatray_binja.services.settings_provider import SettingsProvider
from threatray_binja.services.validation_error import ValidationError
from threatray_binja.ui import binja_ui
from threatray_binja.ui.address_resolver import AddressResolver
from threatray_binja.ui.cluster_analysis_facade import ClusterAnalysisBinjaUIFacade
from threatray_binja.ui.function_retrohunt_facade import FunctionRetrohuntBinjaUIFacade
from threatray_binja.ui.functions_code_detections_facade import FunctionsCodeDetectionsBinjaUIFacade

log = get_log(__name__)


def _build_dependencies(bv, settings_provider: SettingsProvider, mediator, task) -> SimpleNamespace:
    threatray_api = ThreatrayApiImpl(settings_provider)
    disassembler_api = BinjaApiImpl(bv, task)
    color_selector_factory = ColorSelectorFactory(disassembler_api)
    address_resolver = AddressResolver(disassembler_api)

    cluster_facade = ClusterAnalysisBinjaUIFacade(disassembler_api, mediator, color_selector_factory,
                                                  address_resolver, bv)
    retrohunt_facade = FunctionRetrohuntBinjaUIFacade(disassembler_api, threatray_api, color_selector_factory,
                                                      mediator, address_resolver, bv)
    code_detections_facade = FunctionsCodeDetectionsBinjaUIFacade(disassembler_api, threatray_api,
                                                                  color_selector_factory, mediator,
                                                                  address_resolver, bv)
    return SimpleNamespace(
        cluster_analysis_service=ClusterAnalysisService(threatray_api, cluster_facade),
        function_retrohunt_service=FunctionRetrohuntService(threatray_api, retrohunt_facade),
        functions_code_detections_service=FunctionsCodeDetectionsService(
            threatray_api, code_detections_facade, color_selector_factory),
    )


class _FeatureTask(BackgroundTaskThread):
    def __init__(self, controller: 'ThreatrayController', title: str, work: Callable[[SimpleNamespace], None]):
        super().__init__(f'Threatray: {title}', can_cancel=True)
        self.__controller = controller
        self.__title = title
        self.__work = work

    def run(self):
        try:
            dependencies = _build_dependencies(self.__controller.bv,
                                               self.__controller.settings_provider,
                                               self.__controller, self)
            self.__work(dependencies)
        except CanceledError:
            log.info('%s canceled by user.', self.__title)
        except (ThreatrayApiError, ThreatrayPluginSetupError, ValidationError) as e:
            log.error('%s failed: %s', self.__title, e)
            binja_ui.show_message_box_main_thread(f'Threatray - {self.__title}', str(e))
        except Exception as e:  # noqa: BLE001 - surface unexpected errors to the user
            log.exception('Unexpected error during %s: %s', self.__title, e)
            binja_ui.show_message_box_main_thread(f'Threatray - {self.__title}',
                                                  f'An unexpected error occurred: {e}')
        finally:
            self.finish()


class ThreatrayController(MediatorForClusterAnalysis, MediatorForFunctionRetrohunt):
    """Per-BinaryView entry point and cross-feature mediator."""

    def __init__(self, bv, settings_provider: SettingsProvider):
        self.bv = bv
        self.settings_provider = settings_provider

    # --- feature entry points ------------------------------------------------
    def attribute_functions(self):
        if not self.__ensure_configured():
            return
        _FeatureTask(self, 'Attribute Functions',
                     lambda deps: deps.functions_code_detections_service.workflow()).start()

    def find_function_clusters(self, hash_values: Optional[Collection[str]] = None):
        if not self.__ensure_configured():
            return
        _FeatureTask(self, 'Find Function Clusters',
                     lambda deps: deps.cluster_analysis_service.workflow(hash_values)).start()

    def retrohunt_functions(self, selected_addresses: List[Address]):
        if not self.__ensure_configured():
            return
        _FeatureTask(self, 'Retrohunt Functions',
                     lambda deps: deps.function_retrohunt_service.workflow(list(selected_addresses))).start()

    # --- mediator interface (invoked from result tables, on the UI thread) ---
    def call_cluster_analysis(self, hash_values: Collection[str]):
        self.find_function_clusters(hash_values)

    def call_function_retrohunt(self, selected_function_addresses: Iterable[Address]):
        self.retrohunt_functions(list(selected_function_addresses))

    # --- helpers -------------------------------------------------------------
    def __ensure_configured(self) -> bool:
        """Prompt for realm/API key on first use. Returns True if configured."""
        if not self.settings_provider.needs_setup():
            return True
        show_settings_dialog(self.settings_provider)
        if self.settings_provider.needs_setup():
            binja_ui.show_message_box_main_thread(
                'Threatray', 'Plugin is not configured. Please set the realm and API key first.')
            return False
        return True


def show_settings_dialog(settings_provider: SettingsProvider) -> None:
    """Open the realm/API-key settings dialog on the UI thread."""
    from threatray_binja import constants
    from threatray_binja.ui.components.settings_box import SettingsBox
    from threatray_binja.ui.controllers.settings_controller import SettingsController

    def _show():
        controller = SettingsController(settings_provider, constants.PLUGIN_VERSION, constants.PLUGIN_EMAIL)
        box = SettingsBox(controller)
        box.exec()

    binja_ui.run_on_main_thread(_show)
