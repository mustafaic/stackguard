"""E-posta HTML yapi taslari: masaustu Outlook'ta (Word motoru) da tarayicidaki kadar iyi gorunmesi icin.

Outlook'un (Word) bilmedikleri, bu yuzden KULLANILMAZ ya da yedegi vardir:
  * `div` uzerinde margin / padding / arka plan / kenarlik, `span` uzerinde padding, `display:flex|grid|inline-block`,
    `max-width`, `calc()`, CSS degiskenleri  -> yerlesim ic ice TABLOLARLA (role="presentation"), bosluk `td padding`,
    arka plan `td bgcolor` ile kurulur.
  * `border-radius` -> yok sayilir (kose kare gorunur, bozulmaz). Rozetler `span` arka plani + `&nbsp;` ile.
  * Yazi tipi iç ice tablolara miras KALMAZ (Word Times New Roman'a duser) -> her `td`/`th` kendi font-family'sini tasir.
  * Sabit genislik: tablolar piksel `width` ozniteligi tasir (yuzde + max-width Outlook'ta tasar / sag kenardan kirpilir).
  * Telefon (Outlook masaustu `<style>` medya sorgusunu yok sayar): `w` sinifli tablolar ekrana siger, `i` sinifli
    tablonun her satiri alt alta kart olur; CVSS ve yama degerinin etiketini orada CSS yazar (sutun basligi gizlenir).
  * Dugme: VML `roundrect` (Outlook) + normal baglanti (digerleri) -- dugmenin TAMAMI tiklanir.
  * Koyu mod: acik renkli sayfa `bgcolor` ile sabitlenir; `color-scheme: light` bildirilir.

Her yardimci bir HTML parcasi (str) dondurur; kullanici/kaynak kaynakli metin `esc()` ile kacislanir.
Duz metin govdesi her zaman ayrica gonderilir (multipart/alternative)."""

from __future__ import annotations

import html
from typing import Iterable, List, Optional, Sequence, Tuple

from core.branding import APP_NAME

FONT = "font-family:'Segoe UI',Calibri,Arial,Helvetica,sans-serif;"
WIDTH = 680          # kart genisligi (piksel)
PAD = 24             # kart ic bosluk
INNER = WIDTH - 2 * PAD  # icerik genisligi

C = {
    "text": "#111827", "muted": "#6B7280", "line": "#E5E7EB", "head": "#F3F4F6", "page": "#EEF1F5",
    "red": "#B91C1C", "red_bg": "#FDECEC", "amber": "#92400E", "amber_bg": "#FEF3C7",
    "green": "#166534", "green_bg": "#E8F5EC", "blue": "#1D4ED8", "blue_bg": "#E8EFFD", "brand": "#1E3A8A",
}


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _td(style: str = "", **attrs: object) -> str:
    extra = "".join(f' {k}="{esc(v)}"' for k, v in attrs.items())
    return f'<td{extra} style="{FONT}{style}">'


def pill(text: str, fg: str, bg: str) -> str:
    """Rozet: `span` arka plani (Outlook cizer) + `&nbsp;` bosluk; yuvarlak kose yalniz modern istemcilerde."""
    return (f'<span style="background-color:{bg};color:{fg};font-size:12px;font-weight:600;white-space:nowrap;'
            f'border-radius:10px;">&nbsp;{esc(text)}&nbsp;</span>')


def muted(text_html: str, size: int = 12) -> str:
    return f'<span style="color:{C["muted"]};font-size:{size}px;">{text_html}</span>'


def row(content: str, *, pad: str = "0", bg: Optional[str] = None, align: str = "left", style: str = "") -> str:
    """Tek hucreli satir (bosluk = padding). Bos `content` yine bosluk birakir."""
    bgattr = f' bgcolor="{bg}"' if bg else ""
    bgcss = f"background-color:{bg};" if bg else ""
    return (f'<tr><td align="{align}"{bgattr} style="{FONT}padding:{pad};{bgcss}font-size:14px;line-height:20px;'
            f'color:{C["text"]};text-align:{align};{style}">{content}</td></tr>')


def spacer(height: int) -> str:
    return (f'<tr><td height="{height}" style="height:{height}px;font-size:1px;line-height:1px;mso-line-height-rule:exactly;">'
            '&nbsp;</td></tr>')


def heading(title: str, meta: str = "") -> str:
    meta_html = f"&nbsp; {muted(esc(meta))}" if meta else ""
    return row(f'<span style="font-size:16px;font-weight:700;">{esc(title)}</span>{meta_html}', pad="22px 0 8px 0")


def stat_cards(cards: Sequence[Tuple[str, object, str, str]]) -> str:
    """(etiket, deger, yazi rengi, arka plan) -> yan yana esit kutular; kutular arasi bosluk ayri bos sutun."""
    gap = 10
    n = len(cards)
    width = (INNER - gap * (n - 1)) // n
    cells: List[str] = []
    for i, (label, value, fg, bg) in enumerate(cards):
        if i:
            cells.append(f'<td width="{gap}" style="width:{gap}px;font-size:1px;">&nbsp;</td>')
        cells.append(
            f'<td width="{width}" align="center" bgcolor="{bg}" style="{FONT}box-sizing:border-box;width:{width}px;background-color:{bg};'
            f'padding:12px 4px;text-align:center;">'
            f'<span style="font-size:26px;line-height:30px;font-weight:700;color:{fg};">{esc(value)}</span><br>'
            f'<span style="font-size:12px;line-height:16px;color:{C["muted"]};">{esc(label)}</span></td>')
    return (f'<tr><td><table role="presentation" class="w" width="{INNER}" cellpadding="0" cellspacing="0" border="0" '
            f'style="width:{INNER}px;border-collapse:collapse;"><tr>{"".join(cells)}</tr></table></td></tr>')


Col = Tuple[str, int, str]  # (baslik, genislik %, hizalama)


def table_rows(cols: Sequence[Col], rows: Iterable[Sequence[str]]) -> List[str]:
    """Govde satirlari, her biri ayri parca: cagiran, e-posta boyutu dolunca kalanini atabilir. Hucre icerigi HAZIR
    HTML'dir. Genislik yalniz baslik hucresindedir (sabit yerlesimde ilk satir belirler); satir basina tekrar
    edilseydi uzun liste Gmail'in kirpma sinirini asardi."""
    style = (f"font:14px/20px 'Segoe UI',Arial,sans-serif;padding:8px 10px;"
             f"border-bottom:1px solid {C['line']};")
    cells = [f'<td align="{al}" style="{style}">' if al != "left" else f'<td style="{style}">' for _l, _p, al in cols]
    return ['<tr valign="top">' + "".join(f"{td}{cell}</td>" for td, cell in zip(cells, row_)) + "</tr>" for row_ in rows]


def table(cols: Sequence[Col], body: Sequence[str], *, stack: bool = False) -> str:
    """Baslikli tablo (`body` = `table_rows`). Sutun genislikleri yuzde (toplam 100) -> piksele cevrilir. Sutuna
    sigmayan bosluksuz metin (uzun repo / imaj adi) hucre icinde bolunur, yandaki sutuna tasmaz. `stack`: telefonda
    her satir alt alta kart olur."""
    px = [INNER * pct // 100 for _, pct, _ in cols]
    px[-1] += INNER - sum(px)
    head = "".join(
        f'<th width="{w}" align="{al}" bgcolor="{C["head"]}" style="{FONT}box-sizing:border-box;width:{w}px;background-color:{C["head"]};'
        f'padding:8px 10px;color:{C["muted"]};font-size:12px;font-weight:600;text-align:{al};">{esc(label)}</th>'
        for (label, _pct, al), w in zip(cols, px))
    return (f'<tr><td><table role="presentation" class="{"w i" if stack else "w s"}" width="{INNER}" cellpadding="0" '
            f'cellspacing="0" border="0" style="width:{INNER}px;border-collapse:collapse;table-layout:fixed;color:{C["text"]};'
            f'word-wrap:break-word;overflow-wrap:break-word;"><tr class="h">{head}</tr>{"".join(body)}</table></td></tr>')


def data_table(cols: Sequence[Col], rows: Iterable[Sequence[str]]) -> str:
    return table(cols, table_rows(cols, rows))


def kv_table(pairs: Sequence[Tuple[str, str]]) -> str:
    """Anahtar / deger satirlari (uyari e-postalari). Deger HAZIR HTML'dir."""
    left = 130
    rows = "".join(
        f'<tr><td width="{left}" valign="top" style="{FONT}width:{left}px;padding:7px 10px 7px 0;font-size:13px;'
        f'color:{C["muted"]};border-bottom:1px solid {C["line"]};">{esc(k)}</td>'
        f'<td width="{INNER - left}" valign="top" style="{FONT}width:{INNER - left}px;padding:7px 0;font-size:14px;'
        f'line-height:20px;color:{C["text"]};border-bottom:1px solid {C["line"]};">{v}</td></tr>' for k, v in pairs)
    return (f'<tr><td><table role="presentation" class="w" width="{INNER}" cellpadding="0" cellspacing="0" border="0" '
            f'style="width:{INNER}px;border-collapse:collapse;">{rows}</table></td></tr>')


def callout(text_html: str, fg: str, bg: str) -> str:
    """Renkli kutu: arka plan `td bgcolor`."""
    return (f'<tr><td><table role="presentation" class="w" width="{INNER}" cellpadding="0" cellspacing="0" border="0" '
            f'style="width:{INNER}px;border-collapse:collapse;"><tr><td bgcolor="{bg}" style="{FONT}background-color:{bg};'
            f'padding:12px 14px;font-size:14px;line-height:20px;color:{fg};">{text_html}</td></tr></table></td></tr>')


def button(label: str, url: str) -> str:
    """Dolu dugme. Outlook: VML roundrect (tum alan tiklanir); digerleri: renkli td icinde baglanti."""
    href = esc(url)
    width = max(120, 22 + 9 * len(label))
    return (
        f'<tr><td align="left" style="padding:0;">'
        f'<!--[if mso]><v:roundrect xmlns:v="urn:schemas-microsoft-com:vml" xmlns:w="urn:schemas-microsoft-com:office:word" '
        f'href="{href}" style="height:40px;v-text-anchor:middle;width:{width}px;" arcsize="12%" stroke="f" '
        f'fillcolor="{C["blue"]}"><w:anchorlock/><center style="color:#ffffff;font-family:\'Segoe UI\',Arial,sans-serif;'
        f'font-size:14px;font-weight:bold;">{esc(label)}</center></v:roundrect><![endif]-->'
        f'<!--[if !mso]><!-- --><table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>'
        f'<td bgcolor="{C["blue"]}" style="{FONT}background-color:{C["blue"]};border-radius:6px;padding:10px 20px;">'
        f'<a href="{href}" style="{FONT}color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;">{esc(label)}</a>'
        f'</td></tr></table><!--<![endif]--></td></tr>')


def document(rows: Sequence[str], *, title: str, preheader: str = "", header_title: str = "",
             header_sub: str = "", lang: str = "tr", brand: str = APP_NAME) -> str:
    """Tam e-posta belgesi: gri sayfa, 680 px beyaz kart, ustte koyu mavi baslik bandi, `rows` icerik satirlari."""
    header = (
        f'<tr><td bgcolor="{C["brand"]}" style="{FONT}background-color:{C["brand"]};padding:18px {PAD}px;">'
        f'<span style="font-size:14px;line-height:18px;font-weight:600;color:#C7D2FE;">{esc(brand)}</span><br>'
        f'<span style="font-size:22px;line-height:30px;font-weight:700;color:#ffffff;">{esc(header_title or title)}</span>'
        + (f'<br><span style="font-size:13px;line-height:18px;color:#DBEAFE;">{esc(header_sub)}</span>' if header_sub else "")
        + "</td></tr>")
    pre = (f'<div style="display:none;font-size:1px;line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;'
           f'mso-hide:all;">{esc(preheader)}</div>') if preheader else ""
    return (
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">'
        f'<html xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" '
        f'xmlns:o="urn:schemas-microsoft-com:office:office" lang="{lang}"><head>'
        '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light">'
        f'<title>{esc(title)}</title>'
        '<!--[if gte mso 9]><xml><o:OfficeDocumentSettings><o:AllowPNG/><o:PixelsPerInch>96</o:PixelsPerInch>'
        '</o:OfficeDocumentSettings></xml><![endif]-->'
        f'<style type="text/css">body{{margin:0;padding:0;}}table{{border-collapse:collapse;}}'
        f'td,th,p{{font-family:\'Segoe UI\',Calibri,Arial,Helvetica,sans-serif;}}'
        f'@media screen and (max-width:700px){{.card,.w{{width:100%!important;}}}}'
        f'@media screen and (max-width:600px){{.p{{padding:14px 12px!important;}}'
        f'.w{{table-layout:auto!important;}}.w td,.w th{{word-break:break-word;}}'
        f'.i,.i tbody,.i tr,.i td{{display:block!important;width:auto!important;}}'
        f'.i .h{{display:none!important;}}.i tr{{padding:8px 0;border-bottom:1px solid {C["line"]};}}'
        f'.i td{{padding:2px 0!important;border-bottom:0!important;}}.i td+td+td{{display:inline!important;padding:0 8px 0 0!important;}}'
        f'.s td,.s th{{padding-left:3px!important;padding-right:3px!important;}}.s th{{word-break:normal!important;}}.s b{{white-space:nowrap;}}}}</style>'
        # Ayri blok: sozde ogeyi tanimayan istemci yalniz bunu atar.
        f'<style type="text/css">@media screen and (max-width:600px){{'
        f'.i .v::before{{content:"CVSS ";color:{C["muted"]};}}.i .y::before{{content:"Yama: ";font-weight:400;color:{C["muted"]};}}}}</style>'
        '<!--[if mso]><style type="text/css">td,th,p,span,a,center{font-family:\'Segoe UI\',Arial,sans-serif !important;}'
        '</style><![endif]-->'
        f'</head><body bgcolor="{C["page"]}" style="margin:0;padding:0;background-color:{C["page"]};">{pre}'
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="{C["page"]}" '
        f'style="background-color:{C["page"]};"><tr><td align="center" style="padding:16px 8px;">'
        f'<table role="presentation" class="card" width="{WIDTH}" cellpadding="0" cellspacing="0" border="0" '
        f'bgcolor="#ffffff" style="width:{WIDTH}px;max-width:100%;background-color:#ffffff;border:1px solid {C["line"]};">'
        f'{header}'
        f'<tr><td class="p" style="padding:{PAD - 6}px {PAD}px {PAD}px {PAD}px;">'
        f'<table role="presentation" class="w" width="{INNER}" cellpadding="0" cellspacing="0" border="0" style="width:{INNER}px;">'
        f'{"".join(rows)}</table></td></tr></table></td></tr></table></body></html>')


def footer_rows(*, link: Optional[str], link_label: str, notes: Sequence[str]) -> List[str]:
    """Alt bilgi: ayirici cizgi + dugme (varsa) + gri notlar (HAZIR HTML)."""
    out = [spacer(18), f'<tr><td height="1" bgcolor="{C["line"]}" style="height:1px;font-size:1px;line-height:1px;'
                       f'background-color:{C["line"]};">&nbsp;</td></tr>', spacer(16)]
    if link and link.startswith(("http://", "https://")):
        out += [button(link_label, link), spacer(12)]
    for note in notes:
        out.append(row(note, pad="0 0 6px 0", style=f"font-size:12px;color:{C['muted']};"))
    return out
