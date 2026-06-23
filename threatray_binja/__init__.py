"""Threatray plugin for Binary Ninja.

Registers the three features (Attribute Functions, Find Function Clusters,
Retrohunt Functions) plus a Settings command. The heavy lifting lives in
``threatray_binja.ui.plugin``; this module only wires Binary Ninja
``PluginCommand`` registrations to it.

The Binary Ninja imports are guarded so the package (and its platform-independent
submodules) can still be imported headless, e.g. by the unit tests.
"""
try:
    import binaryninja
    from binaryninja.plugin import PluginCommand
    _HAS_BN = True
except ImportError:
    _HAS_BN = False


if _HAS_BN:
    from threatray_binja.api.settings_provider_implementation import SettingsProviderImplementation
    from threatray_binja.constants import PLUGIN_NAME
    from threatray_binja.disassembler.binja_api_impl import BinjaApiImpl
    from threatray_binja.domain.address import Address
    from threatray_binja.logger import get_log

    log = get_log(__name__)

    # The settings file location is independent of any BinaryView.
    _settings_provider = SettingsProviderImplementation(
        BinjaApiImpl(None).get_plugin_settings_path_and_create_parent_dir())

    def _controller(bv):
        from threatray_binja.ui.plugin import ThreatrayController
        return ThreatrayController(bv, _settings_provider)

    def _attribute_functions(bv):
        _controller(bv).attribute_functions()

    def _find_function_clusters(bv):
        _controller(bv).find_function_clusters()

    def _retrohunt_function(bv, func):
        _controller(bv).retrohunt_functions([Address(func.start)])

    def _open_settings(bv=None):
        from threatray_binja.ui.plugin import show_settings_dialog
        show_settings_dialog(_settings_provider)

    def register_plugin_commands() -> None:
        PluginCommand.register(
            f'{PLUGIN_NAME}\\Attribute Functions',
            'Identify which malware families or libraries functions belong to.',
            _attribute_functions)
        PluginCommand.register(
            f'{PLUGIN_NAME}\\Find Function Clusters',
            'Find shared functions across binaries and see how often they occur in the sample set.',
            _find_function_clusters)
        PluginCommand.register_for_function(
            f'{PLUGIN_NAME}\\Retrohunt Function',
            'Find malware and goodware samples with functions similar to the current function.',
            _retrohunt_function)
        PluginCommand.register_global(
            f'{PLUGIN_NAME}\\Settings...',
            'Configure the Threatray realm and API key.',
            _open_settings)

    # Only register the UI-driven commands when the GUI is available. The result
    # views and dialogs depend on PySide6 / binaryninjaui, which cannot load headless.
    if binaryninja.core_ui_enabled():
        register_plugin_commands()
        log.info('%s plugin loaded.', PLUGIN_NAME)
