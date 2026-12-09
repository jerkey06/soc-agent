"""Regresiones del tratamiento de indicadores en reportes para lectura humana."""

import pytest

from vigil_investigate.reporting.defang import defang, defang_fragments


@pytest.mark.parametrize(
    ("original", "expected"),
    [
        ("https://Login.Example/a?x=1&y=2.", "hxxps://Login[.]Example/a?x=1&y=2."),
        (
            "HTTP://localhost/a y ftp://files.example/",
            "HXXP://localhost/a y ftp[:]//files[.]example/",
        ),
        ("mailto:Ana.Perez+SOC@correo.example", "mailto[:]Ana.Perez+SOC[@]correo[.]example"),
        ("192.0.2.7:443, 192[.]0.2.8.", "192[.]0[.]2[.]7:443, 192[.]0[.]2[.]8."),
        ("[2001:db8::7]:443 y [::1]", "[2001[:]db8[:][:]7]:443 y [[:][:]1]"),
        ("::ffff:192.0.2.7", "[:][:]ffff[:]192[.]0[.]2[.]7"),
        (
            "hxxps://a[.]example y ana[@]mail[.]example",
            "hxxps://a[.]example y ana[@]mail[.]example",
        ),
        (
            "München.example y xn--mnchen-3ya.example",
            "München[.]example y xn--mnchen-3ya[.]example",
        ),
        (
            "08/Dec/2026:12:00:00 +0000 · line:45 · EV-EXAMPLE",
            "08/Dec/2026:12:00:00 +0000 · line:45 · EV-EXAMPLE",
        ),
    ],
)
def test_defang_is_idempotent(original, expected):
    assert defang(original) == defang(expected) == expected


def test_defang_spans_fragments_without_moving_their_content():
    chunks = ("ht", "", "tps://portal", ".", "example/path", " ", "ana", "@", "correo.example")
    assert tuple(defang_fragments(chunks)) == (
        "hx",
        "",
        "xps://portal",
        "[.]",
        "example/path",
        " ",
        "ana",
        "[@]",
        "correo[.]example",
    )
