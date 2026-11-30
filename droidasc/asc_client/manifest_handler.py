import zipfile
import sys
import types


class _DummyLogger:
    def __getattr__(self, _name):
        return self._noop

    @staticmethod
    def _noop(*_args, **_kwargs):
        pass


def _dummy_axml_logger():
    dummy_logger = _DummyLogger()
    logging_module = types.ModuleType("axml.helper.logging")
    logging_module.LOGGER = dummy_logger
    # axml imports this optional logging module by its fully qualified name.
    # Install the stub before importing AXMLPrinter to silence library output.
    sys.modules["axml.helper.logging"] = logging_module

    # axml modules cache LOGGER with a module-level import.
    for module_name, module in tuple(sys.modules.items()):
        if module_name.startswith("axml.") and getattr(module, "LOGGER", None):
            module.LOGGER = dummy_logger
    return dummy_logger


def decode_xml(data : bytes, table = None, pretty : bool = True) -> str:
    """Binary XML (the manifest, a layout) as text, resource references by
    name where table (resources.ResourceTable) has one."""
    from droidasc.asc_client import resources

    _dummy_axml_logger()
    from axml.axml import AXMLPrinter

    axml = AXMLPrinter(data)
    if not axml.is_valid():
        raise ValueError("not a valid binary XML")
    xml = axml.get_xml(pretty=pretty).decode("utf-8", errors="replace")
    return resources.name_references(xml, table)


def get_manifest_xml(apk_path : str, pretty : bool = True, names : bool = True) -> str:
    """
    The manifest as text. names: write resource references by name
    (`@string/app_name`) where resources.arsc has one, not by number.
    """
    from droidasc.asc_client import resources

    try:
        manifest_data = resources.read_apk_entry(apk_path, "AndroidManifest.xml")
    except Exception:
        manifest_data = None
    if manifest_data is None:
        with zipfile.ZipFile(apk_path) as zf:
            manifest_data = zf.read("AndroidManifest.xml")

    _dummy_axml_logger()
    from axml.axml import AXMLPrinter

    axml = AXMLPrinter(manifest_data)
    if not axml.is_valid():
        raise ValueError("AndroidManifest.xml is not a valid binary XML")
    xml = axml.get_xml(pretty=pretty).decode("utf-8", errors="replace")
    if names:
        xml = resources.name_references(xml, resources.load(apk_path))
    return xml
