"""Bulgu listelerinin ortak filtre katmani (SCA, imaj, sunucu bulgulari; sunucu ve imaj
detayindaki bulgu tablolari). Her liste ayni URL parametrelerini konusur, boylece sutun
basligindaki filtre menusu, hucredeki rozete tiklama ve filtre cubugu ayni seyi yapar.

Parametreler:
  view : actionable (CVSS >= 7 VE yama var) | risk (CVSS >= 7 / KEV / skorsuz) | all
  sev  : ge7 | critical | high | medium | low   (rozet esikleri app/deps.py severity_badge ile ayni)
  fix  : PATCHED (yama var) | UNPATCHED (yama yok: yama var DISINDAKI her durum) |
         PATCH_AVAILABLE | NO_FIX_YET | FIX_UNKNOWN | WONT_FIX (| CONSTRAINT_BLOCKED | WORKAROUND, SCA)
  kev  : 1 (KEV listesinde, aktif somurulen) | 0 (KEV listesinde degil)
  cvss : alt sinir, 0-10 arasi ondalik (ör. 7.5 -> CVSS >= 7.5; skoru olmayanlar elenir)
  q    : paket adi / CVE / takma ad serbest metni
  repo / host / image : kaynak (route'un kendi kaynak turu; bkz. SourceFilter)
  sort : sutun ya da "sutun:yon" (filtre cubugundaki "Sirala" secimi tek alanla yonu de tasir)

2026-12-11 kullanici istegi: yama var/yok, KEV var/yok, serbest CVSS alt siniri, CVSS artan/azalan siralama ve
kaynak (repo/sunucu/imaj) secimi TUM bulgu listelerinde ayni sekilde calisir.

Gorunum kurali: URL'de `view` YOKSA ve hicbir acik filtre (sev/fix/kev/q) yoksa gorunum
"actionable" (varsayilan, 2026-12-06 kullanici karari). Acik bir filtre girilmisse ve `view`
verilmemisse gorunum "all" olur -- kullanici zaten belirli bir sey ariyor; varsayilan daraltma
onu sessizce "sonuc yok"a dusurmemeli (eski "aramada varsayilan filtreyi atla" kuralinin
genellemesi). Eski `?show=all` linkleri `view=all` sayilir."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import String, case, cast, func, or_, true
from sqlalchemy.orm import Session as DbSession

from app.category_stats import DISPLAY_TZ, OPEN_STATUSES, overdue_clause
from app.i18n import N_
from core.finding_dedupe import distinct_only, excluding_ids, panel_clusters, repeats, shared_id_rows
from core.settings_store import SLA_DAYS_KEY, get_setting
from core.sla import local_date, merged_sla_days
from core.view_policy import actionable_clause, risk_view_clause

VIEWS = ("actionable", "risk", "all")
DEFAULT_VIEW = "actionable"

# (alt sinir dahil, ust sinir haric) -- severity_badge (app/deps.py) ile AYNI esikler.
SEV_RANGES: Dict[str, Tuple[Optional[float], Optional[float]]] = {
    "ge7": (7.0, None), "critical": (9.0, None), "high": (7.0, 9.0), "medium": (4.0, 7.0), "low": (None, 4.0),
}
SEV_LABELS = {"ge7": N_("7 ve üzeri"), "critical": N_("Kritik"), "high": N_("Yüksek"), "medium": N_("Orta"), "low": N_("Düşük")}

FIX_LABELS = {
    "PATCH_AVAILABLE": N_("Yama var"), "NO_FIX_YET": N_("Henüz yama yok"), "FIX_UNKNOWN": N_("Bilinmiyor"),
    "WONT_FIX": N_("Düzeltilmeyecek"), "CONSTRAINT_BLOCKED": N_("Sürüm kısıtı"), "WORKAROUND": N_("Geçici çözüm var"),
}
# Ozet secenekler: "yama var mi yok mu" tek tikla. UNPATCHED = PATCH_AVAILABLE disindaki her durum (skorsuz/bos dahil).
FIX_PATCHED = "PATCHED"
FIX_UNPATCHED = "UNPATCHED"
FIX_GROUP_LABELS = {FIX_PATCHED: N_("Yaması olanlar"), FIX_UNPATCHED: N_("Yaması olmayanlar")}
INFRA_FIX_VALUES = ("PATCH_AVAILABLE", "NO_FIX_YET", "FIX_UNKNOWN", "WONT_FIX")
SCA_FIX_VALUES = tuple(FIX_LABELS)

KEV_LABELS = {"1": N_("KEV listesinde (aktif sömürülen)"), "0": N_("KEV listesinde değil")}
KEV_CHIP_LABELS = {"1": N_("aktif sömürülen"), "0": N_("listede değil")}

# "Sirala" secimi (filtre cubugu): deger "sutun:yon". "" = listenin varsayilani (KEV once, sonra CVSS azalan).
SORT_OPTIONS = (
    ("", N_("Önerilen (KEV önce, CVSS yüksekten)")),
    ("severity:desc", N_("CVSS: yüksekten düşüğe")),
    ("severity:asc", N_("CVSS: düşükten yükseğe")),
    ("first_seen:desc", N_("En yeni bulgu önce")),
    ("first_seen:asc", N_("En eski bulgu önce")),
    ("fix:asc", N_("Önce yaması olanlar")),
    ("package:asc", N_("Paket adı (A-Z)")),
)

# Etiketler Turkce kaynak metindir; sablonlar `tr()` ile arayuz diline cevirir.
VIEW_LABELS = {"actionable": N_("Aksiyon alınabilir"), "risk": N_("Yüksek risk"), "all": N_("Tümü")}
VIEW_HINTS = {
    "actionable": N_("CVSS 7 ve üzeri, yayınlanmış yaması olan bulgular: hemen aksiyon alınabilir."),
    "risk": N_("CVSS 7 ve üzeri, KEV listesindeki veya skoru olmayan bulgular."),
    "all": N_("Önem derecesi ve yama durumundan bağımsız tüm bulgular."),
}


def sev_bucket(score: Any) -> str:
    """CVSS skorunu rozet kovasina cevirir (hucredeki CVSS rozetinden filtre linki icin)."""
    if score is None or score == "":
        return ""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    return "low"


def sev_clause(model: Any, sev: str):
    lo, hi = SEV_RANGES[sev]
    clause = model.severity_cvss_score.is_not(None)
    if lo is not None:
        clause = clause & (model.severity_cvss_score >= lo)
    if hi is not None:
        clause = clause & (model.severity_cvss_score < hi)
    return clause


def search_clause(model: Any, term: str):
    """Paket adi / CVE kimligi / takma ad uzerinde serbest metin arama (ILIKE)."""
    like = f"%{term}%"
    return model.package_name.ilike(like) | model.canonical_vulnerability_id.ilike(like) | cast(model.aliases, String).ilike(like)


_FIX_ORDER = {"PATCH_AVAILABLE": 0, "WORKAROUND": 1, "CONSTRAINT_BLOCKED": 2, "NO_FIX_YET": 3, "FIX_UNKNOWN": 4, "WONT_FIX": 5}


def fix_sort_expr(model: Any):
    """"Yapilacak" sutunu siralamasi: artan yonde once guncellenebilenler (yama var)."""
    return case(*[(model.fix_status == key, rank) for key, rank in _FIX_ORDER.items()], else_=9)


def fix_clause(model: Any, fix: str):
    if fix == FIX_PATCHED:
        return model.fix_status == "PATCH_AVAILABLE"
    if fix == FIX_UNPATCHED:
        return (model.fix_status != "PATCH_AVAILABLE") | model.fix_status.is_(None)
    return model.fix_status == fix


def parse_cvss(raw: Any) -> Optional[float]:
    """'7,5' / '7.5' -> 7.5; aralik disi ya da sayi olmayan deger -> None (filtre yok)."""
    text = str(raw or "").strip().replace(",", ".")
    if not text:
        return None
    try:
        value = round(float(text), 1)
    except ValueError:
        return None
    return value if 0.0 < value <= 10.0 else None


def view_clause(model: Any, view: str):
    if view == "actionable":
        return actionable_clause(model)
    if view == "risk":
        return risk_view_clause(model)
    return None


@dataclass
class Chip:
    """Aktif filtre cipi: `param` kaldirilinca filtre kalkar. `name` her zaman, `value` yalniz
    `translate` ise ceviriden gecer (arama metni kullanicinin yazdigidir, cevrilmez)."""
    param: str
    name: str
    value: str
    translate: bool = True


@dataclass
class SourceFilter:
    """Kaynak secimi (repo / sunucu / imaj). `param`: URL parametresi; `value`: secili deger (bos = hepsi);
    `options`: [(deger, etiket)] -- yalniz kullanicinin kapsamindaki kaynaklar."""
    param: str
    name: str
    value: str = ""
    options: List[Tuple[str, str]] = field(default_factory=list)

    @property
    def label(self) -> str:
        return next((text for value, text in self.options if value == self.value), self.value)


@dataclass
class FilterState:
    view: str
    view_explicit: bool
    sev: str = ""
    fix: str = ""
    kev: str = ""  # "1" = KEV'de, "0" = KEV'de degil, "" = hepsi
    q: str = ""
    cvss: Optional[float] = None
    sla: str = ""
    counts: Dict[str, int] = field(default_factory=dict)
    fix_values: Tuple[str, ...] = INFRA_FIX_VALUES
    source: Optional[SourceFilter] = None

    @property
    def has_explicit(self) -> bool:
        return bool(self.sev or self.fix or self.kev or self.q or self.sla or self.cvss is not None
                    or (self.source and self.source.value))

    @property
    def cvss_text(self) -> str:
        return f"{self.cvss:g}" if self.cvss is not None else ""

    @property
    def chips(self) -> List[Chip]:
        out: List[Chip] = []
        if self.source and self.source.value:
            out.append(Chip(self.source.param, self.source.name, self.source.label, translate=False))
        if self.sev:
            out.append(Chip("sev", N_("Önem"), SEV_LABELS[self.sev]))
        if self.cvss is not None:
            out.append(Chip("cvss", "CVSS", f"≥ {self.cvss:g}", translate=False))
        if self.fix:
            out.append(Chip("fix", N_("Yama"), FIX_GROUP_LABELS.get(self.fix) or FIX_LABELS.get(self.fix, self.fix)))
        if self.kev:
            out.append(Chip("kev", "KEV", KEV_CHIP_LABELS[self.kev]))
        if self.sla:
            out.append(Chip("sla", "SLA", N_("Süresi geçmiş")))
        if self.q:
            out.append(Chip("q", N_("Arama"), self.q, translate=False))
        return out

    @property
    def clear_params(self) -> Dict[str, None]:
        """"Filtreleri temizle" linki icin kaldirilacak parametreler."""
        params = dict.fromkeys(("sev", "fix", "kev", "q", "cvss"))
        if self.sla:
            params["sla"] = None
        if self.source:
            params[self.source.param] = None
        return params

    @property
    def fix_options(self) -> List[Tuple[str, str]]:
        return [(value, FIX_LABELS[value]) for value in self.fix_values]

    @property
    def fix_group_options(self) -> List[Tuple[str, str]]:
        return list(FIX_GROUP_LABELS.items())

    @property
    def kev_options(self) -> List[Tuple[str, str]]:
        return list(KEV_LABELS.items())

    @property
    def sort_options(self) -> List[Tuple[str, str]]:
        return list(SORT_OPTIONS)

    @property
    def sev_options(self) -> List[Tuple[str, str]]:
        return list(SEV_LABELS.items())


def parse_filters(view: str = "", show: str = "", sev: str = "", fix: str = "", kev: str = "", q: str = "",
                  fix_values: Tuple[str, ...] = INFRA_FIX_VALUES, cvss: str = "",
                  source: Optional[SourceFilter] = None, sla: str = "") -> FilterState:
    sev = sev if sev in SEV_RANGES else ""
    fix = fix if fix in fix_values or fix in FIX_GROUP_LABELS else ""
    kev = "1" if kev in ("1", "true", "on") else "0" if kev in ("0", "false", "off") else ""
    q = (q or "").strip()
    if source is not None and source.value not in {value for value, _text in source.options}:
        source.value = ""
    state = FilterState(view="", view_explicit=False, sev=sev, fix=fix, kev=kev, q=q, cvss=parse_cvss(cvss),
                        fix_values=fix_values, source=source, sla="overdue" if sla == "overdue" else "")
    if view in VIEWS:
        state.view, state.view_explicit = view, True
    elif show == "all":
        state.view, state.view_explicit = "all", True
    else:
        state.view = "all" if state.has_explicit else DEFAULT_VIEW
    return state


def _explicit_where(model: Any, state: FilterState) -> list:
    where = []
    if state.sev:
        where.append(sev_clause(model, state.sev))
    if state.cvss is not None:
        where.append(model.severity_cvss_score.is_not(None) & (model.severity_cvss_score >= state.cvss))
    if state.fix:
        where.append(fix_clause(model, state.fix))
    if state.kev == "1":
        where.append(model.kev.is_(True))
    elif state.kev == "0":
        where.append(model.kev.is_not(True))
    if state.q:
        where.append(search_clause(model, state.q))
    return where


def apply_filters(db: DbSession, query: Any, model: Any, state: FilterState, *, count_views: bool = True) -> Any:
    """`query` (durum/sunucu/imaj kapsami ve KAYNAK secimi zaten uygulanmis) uzerine acik filtreleri ve
    gorunumu uygular; her gorunum sekmesi icin (acik filtreler dahil) sayilari doldurur. Ayni zafiyetin farkli
    kimlikli kayitlari tek satirdir (core/finding_dedupe.py); Ozet sayilariyla ayni kural."""
    query = query.where(*_explicit_where(model, state)) if state.has_explicit else query
    if state.sla:
        today = local_date(tz_name=DISPLAY_TZ)
        sla_days = merged_sla_days(get_setting(db, SLA_DAYS_KEY))
        late = overdue_clause(model, sla_days, today)
        query = query.where(model.lifecycle_status.in_(OPEN_STATUSES))
        # Keep every member of a group that has an overdue member: an on-time alias can link two overdue rows.
        scoped = () if query.whereclause is None else (query.whereclause,)
        group_ids = [f.id for group in panel_clusters(model, shared_id_rows(db, model, *scoped, late=late))
                     if any(f.late for f in group) for f in group]
        query = query.where(or_(late, model.id.in_(group_ids)))
    clauses = {view: view_clause(model, view) for view in VIEWS}
    clauses = {view: clause if clause is not None else true() for view, clause in clauses.items()}
    if not count_views:
        query = query.where(clauses[state.view])
        return query.where(distinct_only(db, model, query.whereclause))
    where = () if query.whereclause is None else (query.whereclause,)
    rows = shared_id_rows(db, model, *where, **clauses)
    hidden = {view: [r.id for r in repeats(model, [r for r in rows if getattr(r, view)])] for view in VIEWS}
    chosen = query.where(clauses[state.view], excluding_ids(model, hidden[state.view]))
    # Ayni kapsam ve arama kosullarini her sekme icin yeniden tarama.
    counts = [func.count().filter(clause) for clause in clauses.values()]
    row = db.execute(query.with_only_columns(*counts, maintain_column_froms=True).order_by(None)).one()
    state.counts = {view: n - len(hidden[view]) for view, n in zip(VIEWS, row)}
    return chosen
