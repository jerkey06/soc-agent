"""Importa plantillas de Word con un subconjunto de Jinja y sin relaciones externas."""

import re
from io import BytesIO
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

from docx.opc.exceptions import PackageNotFoundError
from docxtpl import DocxTemplate
from jinja2 import StrictUndefined, Template, TemplateError, nodes
from jinja2.exceptions import SecurityError
from jinja2.runtime import LoopContext
from jinja2.sandbox import ImmutableSandboxedEnvironment
from lxml import etree

_MAX_PACKAGE = 8 * 1024 * 1024
_MAX_EXPANDED = 32 * 1024 * 1024
_MAX_PARTS = 256
_MAX_OUTPUT = 8 * 1024 * 1024
_MIME_DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
_IMAGE_TYPES = {".bmp", ".gif", ".jpeg", ".jpg", ".png", ".tif", ".tiff"}
_RELATIONSHIPS = {
    "officeDocument",
    "extended-properties",
    "custom-properties",
    "styles",
    "settings",
    "webSettings",
    "fontTable",
    "theme",
    "numbering",
    "header",
    "footer",
    "footnotes",
    "endnotes",
    "image",
    "hyperlink",
    "comments",
    "customXml",
    "customXmlProps",
}
_BLOCKED_ELEMENTS = {"altChunk", "binData", "control", "mailMerge", "object", "subDoc"}
_PAGE_FIELD = re.compile(r"(?:PAGE|NUMPAGES)(?:\s+\\\*\s+(?:MERGEFORMAT|ARABIC))?", re.IGNORECASE)
_JINJA_TAG = re.compile(r"\{[{%#]")
_XML_INVALID = re.compile(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def xml_text(value: str) -> str:
    return _XML_INVALID.sub("\ufffd", value)


def _finalize(value: object) -> str:
    return "" if value is None else xml_text(str(value))


class _BoundedTemplate(Template):
    def render(self, *args, **kwargs) -> str:
        chunks = []
        remaining = _MAX_OUTPUT
        for chunk in self.generate(*args, **kwargs):
            remaining -= len(chunk)
            if remaining < 0:
                raise SecurityError("La plantilla DOCX produjo demasiado contenido")
            chunks.append(chunk)
        return "".join(chunks)


_NODES = (
    nodes.TemplateData,
    nodes.Output,
    nodes.Name,
    nodes.Const,
    nodes.Getattr,
    nodes.Getitem,
    nodes.For,
    nodes.If,
    nodes.Compare,
    nodes.Operand,
    nodes.And,
    nodes.Or,
    nodes.Not,
    nodes.Filter,
    nodes.Test,
)


class _TemplateEnvironment(ImmutableSandboxedEnvironment):
    template_class = _BoundedTemplate

    def __init__(self) -> None:
        super().__init__(autoescape=True, undefined=StrictUndefined, finalize=_finalize)
        self.globals.clear()
        self.filters = {key: self.filters[key] for key in ("default", "length")}
        self.tests = {key: self.tests[key] for key in ("defined", "none")}

    def is_safe_attribute(self, obj, attr, value) -> bool:
        return isinstance(obj, LoopContext) and attr in {"index", "first", "last"}

    def is_safe_callable(self, obj) -> bool:
        return False

    def from_string(self, source, globals=None, template_class=None):
        tree = self.parse(source)
        for count, node in enumerate(tree.find_all(nodes.Node), 1):
            if count > 4096 or not isinstance(node, _NODES):
                raise SecurityError("La plantilla DOCX usa sintaxis Jinja no admitida")
            if isinstance(node, nodes.For) and (node.recursive or node.find(nodes.For)):
                raise SecurityError("La plantilla DOCX requiere bucles sencillos sin anidamiento")
        return super().from_string(tree, globals, template_class)


def _validate_relationship(element: etree._Element) -> None:
    relation = element.get("Type", "")
    target = element.get("Target", "")
    allowed = relation.removeprefix(
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
    ) in _RELATIONSHIPS or relation in {
        "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties",
        "http://schemas.openxmlformats.org/package/2006/relationships/metadata/thumbnail",
        "http://schemas.microsoft.com/office/2007/relationships/stylesWithEffects",
    }
    if (
        not allowed
        or element.get("TargetMode", "Internal") != "Internal"
        or not target
        or target.startswith("//")
        or any(char in target for char in (":", "\\", "?", "%"))
    ):
        raise ValueError("La plantilla DOCX contiene relaciones no admitidas")


def _validate_xml(name: str, root: etree._Element, *, template: bool) -> None:
    if name == "[Content_Types].xml" and not any(
        item.get("PartName") == "/word/document.xml" and item.get("ContentType") == _MIME_DOCX
        for item in root
    ):
        raise ValueError("La plantilla debe ser un documento de Word .docx")
    for element in root.iter(etree.Element):
        tag = etree.QName(element).localname
        if template and any(_JINJA_TAG.search(value) for value in element.attrib.values()):
            raise ValueError("La plantilla DOCX admite marcadores únicamente en texto")
        if tag == "Relationship":
            _validate_relationship(element)
        if tag in _BLOCKED_ELEMENTS:
            raise ValueError("La plantilla DOCX contiene objetos o contenido activo")
        if tag == "fldSimple":
            instruction = element.get(
                "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}instr", ""
            )
            if not _PAGE_FIELD.fullmatch(instruction.strip()):
                raise ValueError("La plantilla DOCX solo admite campos de número de página")
        if tag in {"instrText", "delInstrText"} and not _PAGE_FIELD.fullmatch(
            (element.text or "").strip()
        ):
            raise ValueError("La plantilla DOCX solo admite campos de número de página")


def _validate_package(data: bytes, *, template: bool) -> None:
    with ZipFile(BytesIO(data)) as archive:
        members = archive.infolist()
        names = {member.filename for member in members}
        if (
            len(members) > _MAX_PARTS
            or sum(member.file_size for member in members) > _MAX_EXPANDED
            or len(names) != len(members)
            or not {"[Content_Types].xml", "_rels/.rels", "word/document.xml"} <= names
        ):
            raise ValueError("El paquete DOCX está incompleto o fuera de los límites admitidos")
        parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
        for member in members:
            name = member.filename
            path = PurePosixPath(name)
            if (
                not name
                or name != path.as_posix()
                or path.is_absolute()
                or ".." in path.parts
                or "\\" in name
                or member.flag_bits & 1
                or member.compress_type not in {ZIP_STORED, ZIP_DEFLATED}
            ):
                raise ValueError("El paquete DOCX contiene una entrada no admitida")
            if path.suffix.lower() in _IMAGE_TYPES and (
                name.startswith(("word/media/", "docProps/"))
            ):
                continue
            if not name.endswith((".xml", ".rels")):
                raise ValueError("La plantilla DOCX contiene partes incrustadas no admitidas")
            root = etree.fromstring(archive.read(member), parser)
            if root.getroottree().docinfo.doctype:
                raise ValueError("La plantilla DOCX contiene XML con DTD")
            _validate_xml(name, root, template=template)


def render_template(path: Path, context: dict) -> bytes:
    path = path.expanduser()
    if path.suffix.lower() != ".docx":
        raise ValueError("La plantilla debe tener extensión .docx")
    if not path.is_file():
        raise ValueError("La ruta de la plantilla DOCX debe ser un archivo")
    with path.open("rb") as stream:
        data = stream.read(_MAX_PACKAGE + 1)
    if len(data) > _MAX_PACKAGE:
        raise ValueError("La plantilla DOCX excede los 8 MiB")
    try:
        _validate_package(data, template=True)
        document = DocxTemplate(BytesIO(data))
        document.render(context, jinja_env=_TemplateEnvironment(), autoescape=True)
        output = BytesIO()
        document.save(output)
        rendered = output.getvalue()
        _validate_package(rendered, template=False)
    except SecurityError as exc:
        raise ValueError("La plantilla DOCX usa una operación Jinja no admitida") from exc
    except TemplateError as exc:
        raise ValueError("La plantilla DOCX contiene marcadores o variables inválidos") from exc
    except (
        BadZipFile,
        etree.LxmlError,
        PackageNotFoundError,
        LookupError,
        AttributeError,
        TypeError,
        RecursionError,
    ) as exc:
        raise ValueError("No se pudo procesar la estructura de la plantilla DOCX") from exc
    return rendered
