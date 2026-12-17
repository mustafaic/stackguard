"""Ayni zafiyetin farkli kimliklerle kayitli bulgulari: TEK kural, panel ve gunluk ozet ortak kullanir.

The digest and panel share vulnerability identity rules. A CVE identifies
itself. An advisory with exactly one CVE alias identifies that CVE. An advisory
covering several CVEs keeps its own identity. For records without CVE evidence,
non-CVE aliases can establish equivalence within the same source and package.

Kural her zaman "once filtre, sonra tekillestirme": yamasi olan kayit, yamasi bilinmeyen esi yuzunden "yamasi
olanlar" sayisindan dusmez. Panelde sayim SQL'de kalir; Python'a yalniz ortak kimligi olan satirlar gelir."""

from __future__ import annotations

from typing import Any, Dict, Hashable, List, Mapping, Optional, Sequence

from sqlalchemy import BigInteger, all_, and_, case, cast, func, literal, select, true
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, JSONPATH, array_agg
from sqlalchemy.orm import Session

from core.models import Finding, HostFinding, ImageFinding

OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "REOPENED")
GROUP_FIELDS = {
    Finding: ("repo_id", "lockfile_path", "version", "purl", "ecosystem", "package_name"),
    ImageFinding: ("image_digest", "pkg_key", "version"),
    HostFinding: ("host_id", "source_package", "version"),
}

_CVE_PREFIX = "CVE-"
_REPO_FIELDS = GROUP_FIELDS[Finding]


def _group_key(f: Any, fields: Sequence[str]) -> tuple:
    if tuple(fields[:len(_REPO_FIELDS)]) == _REPO_FIELDS:
        # A PURL is the package identity. Without one, ecosystem and package
        # name form the fallback. The leading source, file and version stay.
        purl = getattr(f, "purl", None) or ""
        fallback = ("", "") if purl else (getattr(f, "ecosystem", ""), f.package_name)
        return (f.repo_id, f.lockfile_path, f.version, purl, *fallback,
                *(getattr(f, name) for name in fields[len(_REPO_FIELDS):]))
    return tuple(getattr(f, name) for name in fields)


def _group_columns(model: Any) -> tuple:
    if model is Finding:
        purl = func.coalesce(model.purl, "")
        return (model.repo_id, model.lockfile_path, model.version, purl,
                case((purl == "", model.ecosystem), else_=""),
                case((purl == "", model.package_name), else_=""))
    return tuple(getattr(model, name) for name in GROUP_FIELDS[model])


def package_clause(model: Any, finding: Any) -> Any:
    """Match the source and package of an existing finding."""
    return and_(*(column == value for column, value in zip(
        _group_columns(model), _group_key(finding, GROUP_FIELDS[model]),
    )))


def match_ids(f: Any) -> set[str]:
    canonical = f.canonical_vulnerability_id
    if canonical.upper().startswith(_CVE_PREFIX):
        return {canonical}
    aliases = f.aliases if isinstance(f.aliases, (list, tuple)) else ()
    ids = {i for i in aliases if isinstance(i, str) and i}
    cves = {i for i in ids if i.upper().startswith(_CVE_PREFIX)}
    if cves:
        return cves if len(cves) == 1 else ({canonical} if canonical else set())
    return ids | ({canonical} if canonical else set())


def representative_key(f: Any) -> tuple:
    """Kumede gosterilecek kayit: KEV > CVSS > yamasi olan > kimlik."""
    return (
        not f.kev, -float(f.severity_cvss_score or 0), f.fix_status != "PATCH_AVAILABLE",
        f.canonical_vulnerability_id, getattr(f, "id", None) or 0,
    )


def clusters(findings: Sequence[Any], fields: Sequence[str]) -> List[List[Any]]:
    """Ayni zafiyetin kayitlari bir arada; her kumenin ilk ogesi temsilcidir (`representative_key`)."""
    groups: Dict[tuple, List[Any]] = {}
    for f in findings:
        groups.setdefault(_group_key(f, fields), []).append(f)
    out: List[List[Any]] = []
    for items in groups.values():
        parents = list(range(len(items)))
        first_by_id: Dict[str, int] = {}

        def root(index: int) -> int:
            while parents[index] != index:
                parents[index] = parents[parents[index]]
                index = parents[index]
            return index

        for index, f in enumerate(items):
            for match_id in match_ids(f):
                left, right = root(index), root(first_by_id.setdefault(match_id, index))
                parents[max(left, right)] = min(left, right)
        members_by_root: Dict[int, List[Any]] = {}
        for index, f in enumerate(items):
            members_by_root.setdefault(root(index), []).append(f)
        out.extend(sorted(members, key=representative_key) for members in members_by_root.values())
    return out


# ---- panel: SQL sayimlari ----------------------------------------------------------------------------------------

_STATE = "dedupe_state"  # acik kayit kapanmis esini, kapanmis kayit acik esini gizlemez


def _json_path(expression: str) -> Any:
    return cast(literal(expression), JSONPATH)


def _effective_ids(vuln: Any, aliases: Any) -> Any:
    """PostgreSQL equivalent of match_ids, before cross-row grouping."""
    empty = literal([], JSONB)
    aliases = case((func.jsonb_typeof(aliases) == "array", aliases), else_=empty)
    cves = func.jsonb_path_query_array(
        aliases, _json_path('strict $[*] ? (@ like_regex "^CVE-" flag "i")'), type_=JSONB,
    )
    canonical = func.jsonb_build_array(vuln, type_=JSONB)
    strings = func.jsonb_path_query_array(aliases, _json_path('strict $[*] ? (@.type() == "string")'), type_=JSONB)
    first_cve = func.jsonb_build_array(cves[0], type_=JSONB)
    # Containment admits repeated copies of the same CVE alias.
    return case(
        (vuln.ilike(f"{_CVE_PREFIX}%"), canonical),
        (cves == empty, canonical.concat(strings)),
        (cves.contained_by(first_cve), first_cve),
        else_=canonical,
    )


def shared_id_rows(session: Session, model: Any, *where: Any, **extra: Any) -> List[Any]:
    """`where` kapsaminda ayni kaynak + pakette kimligi baska bir kayitla ortak olan satirlar (hafif sutunlar +
    `extra` ifadeleri). Tekrar icermeyen tabloda bos doner."""
    state = case((model.lifecycle_status.in_(OPEN_STATUSES), "OPEN"), else_=model.lifecycle_status)
    group = _group_columns(model)
    base = select(
        model.id.label("id"), *(c.label(f"g{n}") for n, c in enumerate((*group, state))),
    ).where(*where).cte("dedupe_scope")
    keys = [base.c[f"g{n}"] for n in range(len(group) + 1)]
    # Single-row packages cannot have duplicates. Keep the scoped projection
    # narrow and read advisory data only for packages with multiple records.
    packages = select(*keys).group_by(*keys).having(func.count() > 1).subquery()
    possible = (
        select(base.c.id, *keys, model.canonical_vulnerability_id.label("vuln"), model.aliases.label("aliases"))
        .select_from(base.join(packages, and_(*(key == packages.c[key.key] for key in keys)))
                     .join(model, model.id == base.c.id))
        .subquery()
    )
    identifiers = _effective_ids(possible.c.vuln, possible.c.aliases)
    expanded = func.jsonb_array_elements_text(identifiers).table_valued("value").render_derived(name="identifier")
    local_ids = (
        select(expanded.c.value).where(expanded.c.value.is_not(None), expanded.c.value != "")
        .distinct().correlate(possible).lateral("local_ids")
    )
    matches = (
        select(array_agg(possible.c.id).label("ids")).select_from(possible.join(local_ids, true()))
        .group_by(*(possible.c[key.key] for key in keys), local_ids.c.value)
        .having(func.count() > 1).subquery()
    )
    return session.execute(
        select(model.id, *(getattr(model, name) for name in GROUP_FIELDS[model]),
               state.label(_STATE), model.canonical_vulnerability_id, model.aliases, model.kev,
               model.severity_cvss_score, model.fix_status.label("fix_status"),
               *[clause.label(name) for name, clause in extra.items()])
        .where(model.id.in_(select(func.unnest(matches.c.ids))))
    ).all()


def panel_clusters(model: Any, rows: Sequence[Any]) -> List[List[Any]]:
    return clusters(rows, (*GROUP_FIELDS[model], _STATE))


def repeats(model: Any, rows: Sequence[Any]) -> List[Any]:
    """`rows` icinde temsilcisi baska bir satir olanlar (sayimdan dusulecekler)."""
    return [f for members in panel_clusters(model, rows) for f in members[1:]]


def without_repeats(model: Any, rows: Sequence[Any]) -> Any:
    """Listeye eklenecek kosul: tekrar eden kayitlar gosterilmez."""
    return excluding_ids(model, [f.id for f in repeats(model, rows)])


def excluding_ids(model: Any, hidden: Sequence[int]) -> Any:
    """Exclude duplicate rows already identified while counting a view."""
    return model.id != all_(literal(hidden, ARRAY(BigInteger))) if hidden else true()


def distinct_only(session: Session, model: Any, *where: Any) -> Any:
    """`where` ile AYNI sorguya eklenecek kosul: her zafiyet bir satir."""
    return without_repeats(model, shared_id_rows(session, model, *where))


def grouped_counts(session: Session, model: Any, column: Any, flags: Mapping[str, Optional[Any]],
                   *where: Any) -> Dict[Hashable, Dict[str, int]]:
    """{sutun degeri: {ad: sayi}}: her ad kendi kosuluyla (None = hepsi) ayri tekillestirilir."""
    clauses = {name: clause if clause is not None else true() for name, clause in flags.items()}
    out = {
        row[0]: dict(zip(clauses, row[1:])) for row in session.execute(
            select(column, *[func.count().filter(clause) for clause in clauses.values()])
            .select_from(model).where(*where).group_by(column)).all()
    }
    rows = shared_id_rows(session, model, *where, by=column, **{f"is_{name}": c for name, c in clauses.items()})
    by_value: Dict[Hashable, List[Any]] = {}
    for row in rows:
        by_value.setdefault(row.by, []).append(row)
    for value, candidates in by_value.items():
        for name in clauses:
            out[value][name] -= len(repeats(model, [f for f in candidates if getattr(f, f"is_{name}")]))
    return out
