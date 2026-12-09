import hashlib
import io
from email.message import EmailMessage

from vigil_investigate.tools import email

_ARTIFACT = "ART-1"
_ATTACHMENT = b"Contenido inerte https://adjunto.example/omitido"


class _Context:
    case_id = "INC-TEST"

    def __init__(self, content):
        self.content = content

    def open_artifact(self, artifact_id):
        assert artifact_id == _ARTIFACT
        return io.BytesIO(self.content)


def analyze(raw):
    return email.analyze(email.EmailIn(artifact_id=_ARTIFACT), _Context(raw))


def test_mime_extracts_ordered_headers_claims_links_and_attachment_hash():
    mail = EmailMessage()
    mail["From"] = "Facturas <contabilidad@origen.example>"
    mail["Reply-To"] = "soporte@respuesta.example"
    mail["Return-Path"] = "<rebotes@ORIGEN.EXAMPLE>"
    mail["To"] = "ana@destino.example"
    mail["Subject"] = "Revisión mensual"
    mail["Received"] = "from first.example by inbound.example"
    mail["Received"] = "from second.example by first.example"
    mail["Authentication-Results"] = (
        "inbound.example; spf=pass (nota; dmarc=pass); "
        'dkim/1=fail reason="texto; spf=fail"; dmarc=none'
    )
    mail["Received-SPF"] = "softfail (relay.example)"
    mail.set_content("Texto sin copiar. hxxps://visible[.]example/aviso", cte="base64")
    mail.add_alternative(
        '<a href="https://visible.example/aviso">Aviso</a>'
        '<a href="https://pagina.example/consulta?a=1&amp;b=2">Consulta</a>'
        '<form action="javascript:void(0)"></form>',
        subtype="html",
        cte="quoted-printable",
    )
    mail.add_attachment(
        _ATTACHMENT, maintype="application", subtype="octet-stream", filename="notas ñ.txt"
    )

    result = analyze(mail.as_bytes())
    assert result.status == "ok"
    data = result.data
    assert next(h.value for h in data.headers if h.name == "subject") == "Revisión mensual"
    assert [h.source_ref for h in data.headers if h.name == "received"] == [
        "header:received:1",
        "header:received:2",
    ]
    assert [(x.method, x.result) for x in data.authentication_claims] == [
        ("spf", "pass"),
        ("dkim", "fail"),
        ("dmarc", "none"),
        ("spf", "softfail"),
    ]
    assert data.authentication_verified is False
    (mismatch,) = data.sender_mismatches
    assert (mismatch.from_domain, mismatch.compared_domain) == (
        "origen.example",
        "respuesta.example",
    )
    assert mismatch.source_refs == ["header:from:1", "header:reply-to:1"]
    assert [(u.value, u.source_refs) for u in data.urls] == [
        ("https://visible.example/aviso", ["mime:1.1.1", "mime:1.1.2"]),
        ("https://pagina.example/consulta?a=1&b=2", ["mime:1.1.2"]),
    ]
    (item,) = data.attachments
    assert item.filename == "notas ñ.txt" and item.hash_basis == "decoded"
    assert item.size_bytes == len(_ATTACHMENT)
    assert item.sha256 == hashlib.sha256(_ATTACHMENT).hexdigest()
    assert "Texto sin copiar" not in data.model_dump_json()
    assert "adjunto.example" not in data.model_dump_json()
    assert "visible.example" not in repr(result.summary)


def test_forwarded_mail_is_opaque_and_labels_the_reserialized_hash():
    forwarded = EmailMessage()
    forwarded["From"] = "autor@ejemplo.example"
    forwarded.set_content("https://interno.example/oculto")
    mail = EmailMessage()
    mail["From"] = "ana@ejemplo.example"
    mail.set_content("Correo exterior")
    mail.add_attachment(forwarded, filename="reenviado.eml")
    result = analyze(mail.as_bytes())
    assert result.status == "partial"
    (item,) = result.data.attachments
    assert item.media_type == "message/rfc822"
    assert item.hash_basis == "serialized_mime"
    assert item.sha256 and len(item.sha256) == 64
    assert result.data.urls == []
    assert any("reserializado" in reason for reason in result.limitations)


def test_malformed_attachment_has_no_hash():
    result = analyze(
        b"From: ana@example.test\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename=datos.txt\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n@@@\r\n"
    )
    assert result.status == "partial"
    (item,) = result.data.attachments
    assert item.sha256 is item.size_bytes is item.hash_basis is None


def test_invalid_and_oversize_inputs_return_controlled_errors(monkeypatch):
    assert analyze(b"texto sin cabeceras").status == "error"
    monkeypatch.setattr(email, "MAX_MESSAGE_BYTES", 20)
    result = analyze(b"From: ana@example.test\r\n\r\nHola")
    assert result.status == "error" and result.data is None
    assert "10 MiB" in result.limitations[0]


def test_body_and_url_counts_are_bounded(monkeypatch):
    monkeypatch.setattr(email, "MAX_TEXT_BYTES", 90)
    monkeypatch.setattr(email, "MAX_URLS", 1)
    content = (
        b"From: ana@example.test\r\n\r\nhttps://first.example/a https://second.example/b "
        + b"x" * 90
    )
    result = analyze(content)
    assert result.status == "partial"
    assert [u.value for u in result.data.urls] == ["https://first.example/a"]
    assert "URLs recortadas por longitud o cantidad" in result.data.limitations
    assert "Texto MIME recortado por tamaño" in result.data.limitations


def test_utf8_headers_and_a_dkim_signature_without_results():
    result = analyze(
        (
            "From: Noelia <ana@origen.example>\r\n"
            "Subject: Revisión de nómina\r\n"
            "DKIM-Signature: v=1; d=origen.example; s=local\r\n\r\n"
            "Cuerpo"
        ).encode()
    )
    assert result.status == "ok"
    assert any(head.value == "Revisión de nómina" for head in result.data.headers)
    assert any(head.name == "dkim-signature" for head in result.data.headers)
    assert result.data.authentication_claims == []
    assert result.data.authentication_verified is False
