"""Analytique — matrice de couverture ATT&CK.

Vue transverse en lecture seule : pour chaque technique ATT&CK, on agrège ce que
l'activité Purple du périmètre courant a touché (étapes d'attaque exécutées + leur
verdict défensif, vulnérabilités, tickets de détection, actions d'audit) et ce que la
bibliothèque de scénarios couvre. Le cloisonnement est assuré par la RLS : les tables
métier sont filtrées au périmètre client du rôle ; le référentiel et les scénarios sont
globaux (CTI transverse).
"""
from __future__ import annotations

import uuid
from collections.abc import Sequence

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import rls_session
from app.security.context import SecurityContext
from app.security.matrix import Action, allowed
from app.security.rbac import require

router = APIRouter(prefix="/api/analytics", tags=["analytics"])


def as_client_ids(value: str | uuid.UUID | Sequence[str] | None) -> list[str]:
    """Normalise un filtre client en liste d'identifiants (chaînes).

    Le sélecteur de périmètre du header envoie N valeurs répétées (`?client_id=a&
    client_id=b`) ; les appels internes et les tests passent parfois un scalaire. Ce
    filtre ne fait que RESTREINDRE à l'intérieur du périmètre RLS déjà appliqué à la
    session : une valeur hors périmètre ne ramène rien, elle n'élargit jamais.
    """
    if value is None or value == "":
        return []
    if isinstance(value, str | uuid.UUID):
        return [str(value)]
    return [str(v) for v in value if v]

# Ordre canonique des tactiques pour l'affichage en colonnes. Enterprise en tête, puis les
# tactiques propres aux matrices Mobile (network-effects, remote-service-effects) et ICS
# (evasion, inhibit-response-function, impair-process-control) intercalées à une place
# cohérente. Une tactique hors liste retombe en fin (bucket « non-mappée »).
_TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "evasion",
    "defense-impairment", "stealth", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration",
    "inhibit-response-function", "impair-process-control", "impact",
]

# Meilleur verdict défensif observé (du plus favorable au moins favorable).
_VERDICT_RANK = ["prevented", "alerted", "logged", "no_telemetry", "not_tested"]


async def compute_attack_matrix(
    s: AsyncSession, client_id: str | Sequence[str] | None = None
) -> dict:
    """Agrège la couverture ATT&CK sur la session fournie.

    Le cloisonnement RLS, s'il s'applique, est déjà porté par la session (contexte
    posé en amont). Fonction pure d'agrégation → testable directement.

    `client_id` restreint aux clients sélectionnés les quatre agrégats métier qui
    portent un `client_id` (étapes d'attaque, vulnérabilités, tickets, actions
    d'audit). Le référentiel et les scénarios sont du CTI GLOBAL, hors cloisonnement
    client : leur colonne « couvert par un scénario » reste donc inchangée.
    """
    cids = as_client_ids(client_id)
    cf = " AND client_id = ANY(CAST(:cids AS uuid[]))" if cids else ""
    p = {"cids": cids} if cids else {}

    ref = (await s.execute(text(
        "SELECT ext_id, name, tactic, "
        "COALESCE((SELECT array_agg(x) FROM jsonb_array_elements_text(data->'tactics') x), "
        "ARRAY[]::text[]) AS tactics "
        "FROM ref_attack_technique"
    ))).all()
    steps = (await s.execute(text(
        "SELECT technique, verdict, count(*) c FROM attack_step "
        f"WHERE technique IS NOT NULL{cf} GROUP BY technique, verdict"
    ), p)).all()
    vulns = (await s.execute(text(
        "SELECT t AS technique, count(*) c FROM vulnerability v, "
        "jsonb_array_elements_text(v.techniques) t WHERE v.deleted_at IS NULL"
        f"{cf.replace('client_id', 'v.client_id')} GROUP BY t"
    ), p)).all()
    tickets = (await s.execute(text(
        "SELECT technique_attack technique, count(*) c FROM detection_ticket "
        f"WHERE technique_attack IS NOT NULL AND deleted_at IS NULL{cf} "
        "GROUP BY technique_attack"
    ), p)).all()
    actions = (await s.execute(text(
        "SELECT technique_attack technique, count(*) c FROM audit_action "
        f"WHERE technique_attack IS NOT NULL AND deleted_at IS NULL{cf} "
        "GROUP BY technique_attack"
    ), p)).all()
    scenarios = (await s.execute(text(
        "SELECT t AS technique, count(*) c FROM scenario sc, "
        "jsonb_array_elements_text(sc.techniques) t WHERE sc.deleted_at IS NULL GROUP BY t"
    ))).all()

    tech: dict[str, dict] = {}

    def _entry(code: str) -> dict:
        return tech.setdefault(code, {
            "ext_id": code, "name": None, "tactic": None, "tactics": [],
            "steps": 0, "vulns": 0, "tickets": 0, "actions": 0, "scenarios": 0,
            "verdicts": {}, "best_verdict": None,
        })

    for r in ref:
        e = _entry(r.ext_id)
        e["name"] = r.name
        e["tactic"] = r.tactic
        # Toutes les tactiques rattachées (multi-tactiques ATT&CK) ; repli sur la
        # tactique primaire pour les référentiels mono-tactique historiques.
        e["tactics"] = list(r.tactics) if r.tactics else ([r.tactic] if r.tactic else [])
    for r in steps:
        e = _entry(r.technique)
        e["steps"] += r.c
        e["verdicts"][r.verdict] = e["verdicts"].get(r.verdict, 0) + r.c
    for r in vulns:
        _entry(r.technique)["vulns"] += r.c
    for r in tickets:
        _entry(r.technique)["tickets"] += r.c
    for r in actions:
        _entry(r.technique)["actions"] += r.c
    for r in scenarios:
        _entry(r.technique)["scenarios"] += r.c

    for e in tech.values():
        for v in _VERDICT_RANK:
            if e["verdicts"].get(v):
                e["best_verdict"] = v
                break
        e["used"] = bool(e["steps"] or e["vulns"] or e["tickets"] or e["actions"])
        e["in_library"] = bool(e["scenarios"])
        # Détecté : une réponse défensive a été observée (prévenu / alerté / journalisé).
        e["detected"] = e["best_verdict"] in ("prevented", "alerted", "logged")

    # ── Hiérarchie technique / sous-technique (T1055 ⊃ T1055.011) ────────────
    # Les sous-techniques sont rattachées à leur parent ; la couverture se cumule
    # du sous vers le parent (comportement ATT&CK Navigator).
    def _parent_code(code: str) -> str:
        return code.split(".")[0]

    parents: dict[str, dict] = {}
    for code, e in tech.items():
        if "." not in code:
            parents.setdefault(code, e)
    # Parents manquants (sous-technique orpheline) : créer un stub.
    for code in tech:
        if "." in code:
            pc = _parent_code(code)
            if pc not in parents:
                parents[pc] = _entry(pc)
    for p in parents.values():
        p["subtechniques"] = []
    for code, e in tech.items():
        if "." in code:
            parents[_parent_code(code)]["subtechniques"].append(e)

    # Cumul : le parent est couvert/détecté si lui-même ou une sous-technique l'est.
    for p in parents.values():
        subs = p["subtechniques"] = sorted(p["subtechniques"], key=lambda x: x["ext_id"])
        p["sub_count"] = len(subs)
        p["sub_used"] = sum(1 for s in subs if s["used"])
        p["used"] = p["used"] or any(s["used"] for s in subs)
        p["detected"] = p["detected"] or any(s["detected"] for s in subs)
        if not p["best_verdict"]:
            for v in _VERDICT_RANK:
                if any(s["verdicts"].get(v) for s in subs):
                    p["best_verdict"] = v
                    break

    def _tactic_key(t: str | None) -> tuple[int, str]:
        if t in _TACTIC_ORDER:
            return (_TACTIC_ORDER.index(t), t)
        return (len(_TACTIC_ORDER), t or "non-mappée")

    # Placement multi-tactiques : une technique parente apparaît dans CHAQUE colonne à
    # laquelle elle (ou l'une de ses sous-techniques) se rattache — fidèle au Navigator.
    # Le même objet est référencé dans plusieurs listes ; les KPIs restent comptés une
    # seule fois (agrégés sur `parents.values()`).
    tactics: dict[str, list] = {}
    for e in parents.values():
        tacs = list(e.get("tactics") or ([e["tactic"]] if e.get("tactic") else []))
        for st in e.get("subtechniques", []):
            for t in (st.get("tactics") or ([st["tactic"]] if st.get("tactic") else [])):
                if t not in tacs:
                    tacs.append(t)
        for t in (tacs or ["non-mappée"]):
            tactics.setdefault(t, []).append(e)
    ordered = sorted(tactics.items(), key=lambda kv: _tactic_key(kv[0]))

    # ── KPIs au niveau parent (avec cumul) : chiffres lisibles quel que soit le
    # volume du référentiel (≈200 techniques parentes vs 697 avec sous-techniques).
    parent_total = len(parents)
    covered = sum(1 for e in parents.values() if e["used"])
    detected = sum(1 for e in parents.values() if e["used"] and e["detected"])
    gaps = sum(1 for e in parents.values() if e["used"] and not e["detected"])
    untested = sum(1 for e in parents.values() if e.get("name") is not None and not e["used"])
    return {
        "tactics": [
            {"tactic": name, "techniques": sorted(items, key=lambda x: x["ext_id"])}
            for name, items in ordered
        ],
        "summary": {
            "reference_total": len(ref),
            "parent_total": parent_total,
            "techniques_touched": covered,
            "coverage_pct": round(covered / parent_total * 100) if parent_total else 0,
            "covered": covered,
            "detected": detected,
            "gaps": gaps,
            "untested": untested,
        },
    }


@router.get("/attack-matrix")
async def attack_matrix(
    client_id: list[str] = Query(default=[]),
    # Ancrage d'autorisation : tout rôle a L sur les étapes d'attaque ; la RLS fait le
    # reste (aucune donnée hors périmètre ne peut être agrégée).
    ctx: SecurityContext = Depends(require("attack_steps", Action.L)),
):
    async with rls_session(
        user_id=ctx.user_id, role=ctx.role, client_scope=ctx.client_scope
    ) as s:
        return await compute_attack_matrix(s, client_id=client_id)


# Verdicts « caught » : une réponse défensive a eu lieu (prévenu / alerté / journalisé).
_CAUGHT = ("prevented", "alerted", "logged")

# Statuts de vulnérabilité considérés « fermés » (corrigée / résolue / fermée / acceptée).
# Les jeux de données mélangent les orthographes masculin/féminin (`corrige` vs `corrigee`) :
# on couvre les deux, sinon une vuln corrigée serait comptée comme encore active.
_CLOSED_VULN = (
    "corrige", "corrigee", "resolu", "resolue",
    "ferme", "fermee", "accepte", "acceptee",
)
_CLOSED_VULN_SQL = "(" + ", ".join(f"'{v}'" for v in _CLOSED_VULN) + ")"


async def compute_cockpit(
    s, client_id: str | Sequence[str] | None = None, *, can_read_journal: bool = True
) -> dict:
    """Indicateurs du tableau de bord, agrégés sur la session fournie (cloisonnée RLS).

    Regroupe : posture des verdicts, taux de détection, angles morts, vulnérabilités
    (dont criticals hors SLA), audits par type, et un aperçu du journal.

    La posture (verdicts, taux de détection, angles morts) est mesurée sur le POOL du
    dernier exercice (run) de chaque audit — méthode unique, identique à celle de la
    tendance : les runs anciens d'un même audit ne comptent pas.

    `client_id` (optionnel) restreint l'agrégation à un ou plusieurs clients, à
    l'intérieur du périmètre RLS déjà appliqué (confort des rôles multi-clients).
    Scalaire ou séquence — cf. `as_client_ids`.
    """
    cids = as_client_ids(client_id)
    cf = " AND client_id = ANY(CAST(:cids AS uuid[]))" if cids else ""
    p = {"cids": cids} if cids else {}

    # Pool « dernier run par audit » : même critère de date que la tendance.
    last_run_pool = (
        "SELECT DISTINCT ON (audit_id) id FROM purple_exercise "
        f"WHERE deleted_at IS NULL{cf} "
        "ORDER BY audit_id, coalesce(date, created_at::date) DESC, created_at DESC"
    )

    # Posture des verdicts (étapes d'attaque du dernier run de chaque audit).
    verdict_rows = (await s.execute(text(
        "SELECT verdict, count(*) c FROM attack_step "
        f"WHERE exercise_id IN ({last_run_pool}){cf} GROUP BY verdict"
    ), p)).all()
    verdicts = {r.verdict: r.c for r in verdict_rows}
    tested = sum(v for k, v in verdicts.items() if k != "not_tested")
    caught = sum(verdicts.get(k, 0) for k in _CAUGHT)
    blind = verdicts.get("no_telemetry", 0)
    detection_rate = round(caught / tested * 100) if tested else None

    # Angles morts par tactique (maquette §panel.blind) : mêmes runs poolés, regroupés
    # par tactique du référentiel ; restitués plus bas en ordre kill-chain (inconnues en fin).
    blind_tac_rows = (await s.execute(text(
        "SELECT coalesce(r.tactic, '?') AS tactic, count(*) c "
        "FROM attack_step a LEFT JOIN ref_attack_technique r ON r.ext_id = a.technique "
        f"WHERE a.verdict = 'no_telemetry' AND a.exercise_id IN ({last_run_pool})"
        f"{cf.replace('client_id', 'a.client_id')} "
        "GROUP BY 1"
    ), p)).all()

    # Vulnérabilités : total, par sévérité, et criticals hors SLA.
    vuln_total = (await s.execute(text(
        f"SELECT count(*) FROM vulnerability WHERE deleted_at IS NULL{cf}"
    ), p)).scalar_one()
    sev_rows = (await s.execute(text(
        f"SELECT severite, count(*) c FROM vulnerability WHERE deleted_at IS NULL{cf} "
        "GROUP BY severite"
    ), p)).all()
    p1_breached = (await s.execute(text(
        f"SELECT count(*) FROM vulnerability WHERE deleted_at IS NULL{cf} "
        "AND sla_niveau = 'P1' AND sla_echeance < now()::date "
        f"AND statut NOT IN {_CLOSED_VULN_SQL}"
    ), p)).scalar_one()

    # Audits : total et répartition par type.
    audit_total = (await s.execute(text(
        f"SELECT count(*) FROM audit WHERE deleted_at IS NULL{cf}"
    ), p)).scalar_one()
    cat_rows = (await s.execute(text(
        f"SELECT categorie, count(*) c FROM audit WHERE deleted_at IS NULL{cf} "
        "GROUP BY categorie"
    ), p)).all()

    exercise_total = (await s.execute(text(
        f"SELECT count(*) FROM purple_exercise WHERE deleted_at IS NULL{cf}"
    ), p)).scalar_one()

    # Aperçu du journal (dernières entrées) — réservé aux rôles ayant journal:L.
    # Acteur résolu via app_user (comme /journal) ; colonnes qualifiées `j.` car
    # `created_at` existe aussi dans app_user.
    jrows = []
    if can_read_journal:
        jrows = (await s.execute(text(
            "SELECT j.seq, j.event_type, "
            "COALESCE(j.actor_label, u.display_name, u.email) AS actor_label, "
            "j.client_id, j.created_at "
            "FROM journal j LEFT JOIN app_user u ON u.id = j.actor_id "
            f"WHERE true{cf} ORDER BY j.seq DESC LIMIT 8"
        ), p)).all()

    # ── Couverture par tactique MITRE (ordre kill-chain) ──────────────────────
    # Pour chaque tactique : techniques TESTÉES (distinct) et détectées, sur le pool
    # du dernier run par audit — même photographie que la posture et les angles morts.
    # Une technique jamais testée ne crée pas de tactique dans la bande.
    tac_rows = (await s.execute(text(
        "SELECT r.tactic, a.technique, "
        " bool_or(a.verdict IN ('prevented','alerted','logged')) AS detected "
        "FROM attack_step a JOIN ref_attack_technique r ON r.ext_id = a.technique "
        "WHERE a.technique IS NOT NULL AND a.verdict != 'not_tested' "
        f"AND a.exercise_id IN ({last_run_pool})"
        f"{cf.replace('client_id', 'a.client_id')} "
        "GROUP BY r.tactic, a.technique"
    ), p)).all()
    by_tac: dict[str, dict] = {}
    for r in tac_rows:
        e = by_tac.setdefault(r.tactic or "non-mappée", {"tot": 0, "det": 0})
        e["tot"] += 1
        if r.detected:
            e["det"] += 1

    def _tac_rank(t: str) -> int:
        return _TACTIC_ORDER.index(t) if t in _TACTIC_ORDER else len(_TACTIC_ORDER)

    tactic_coverage = [
        {
            "tactic": t, "total": v["tot"], "detected": v["det"],
            "state": ("detected" if v["det"] == v["tot"] else
                      "gap" if v["det"] == 0 else "partial"),
        }
        for t, v in sorted(by_tac.items(), key=lambda kv: _tac_rank(kv[0]))
    ]

    # Angles morts par tactique, ordre kill-chain ('?' et inconnues en fin).
    blind_tactics = [
        {"tactic": r.tactic, "count": r.c}
        for r in sorted(blind_tac_rows, key=lambda r: _tac_rank(r.tactic))
    ]

    # ── Tendance du taux de détection ─────────────────────────────────────────
    # Posture cumulée : à chaque point (fins de mois, ≤12), on retient le dernier run
    # de chaque audit à cette date et on mesure caught/tested sur ces runs.
    ex_rows = (await s.execute(text(
        "SELECT id, audit_id, coalesce(date, created_at::date) AS d "
        f"FROM purple_exercise WHERE deleted_at IS NULL{cf}"
    ), p)).all()
    trend: list[dict] = []
    if ex_rows:
        step_rows = (await s.execute(text(
            f"SELECT exercise_id, verdict FROM attack_step WHERE true{cf}"
        ), p)).all()
        steps_by_ex: dict[str, list[str]] = {}
        for r in step_rows:
            steps_by_ex.setdefault(str(r.exercise_id), []).append(r.verdict)

        import datetime as _dt

        today = _dt.date.today()
        first = min(r.d for r in ex_rows)
        # Fins de mois entre le premier run et aujourd'hui, plafonnées à 12 points.
        buckets: list[_dt.date] = []
        y, m = first.year, first.month
        while (y, m) <= (today.year, today.month):
            nm_y, nm_m = (y + 1, 1) if m == 12 else (y, m + 1)
            eom = _dt.date(nm_y, nm_m, 1) - _dt.timedelta(days=1)
            buckets.append(min(eom, today))
            y, m = nm_y, nm_m
        if len(buckets) > 12:
            stride = -(-len(buckets) // 12)  # plafonner en gardant le dernier point
            kept = buckets[::stride]
            if kept[-1] != buckets[-1]:
                kept.append(buckets[-1])
            buckets = kept

        for d in buckets:
            latest: dict[str, tuple] = {}  # audit_id -> (date, exercise_id)
            for r in ex_rows:
                if r.d <= d and (str(r.audit_id) not in latest or r.d >= latest[str(r.audit_id)][0]):
                    latest[str(r.audit_id)] = (r.d, str(r.id))
            tested_n = caught_n = 0
            for _, exid in latest.values():
                for v in steps_by_ex.get(exid, []):
                    if v != "not_tested":
                        tested_n += 1
                        if v in ("prevented", "alerted", "logged"):
                            caught_n += 1
            trend.append({
                "date": d.isoformat(),
                "tested": tested_n, "caught": caught_n,
                "pct": round(caught_n / tested_n * 100) if tested_n else 0,
                "audits": len(latest),
            })

    return {
        "kpis": {
            "detection_rate": detection_rate,
            "blind_spots": blind,
            "p1_breached": p1_breached,
            "audits": audit_total,
        },
        "posture": {
            "verdicts": verdicts,
            "tested": tested,
            "caught": caught,
        },
        "blind_tactics": blind_tactics,
        "vulnerabilities": {
            "total": vuln_total,
            "by_severity": {r.severite: r.c for r in sev_rows},
        },
        "audits_by_type": {r.categorie: r.c for r in cat_rows},
        "exercises": exercise_total,
        "tactic_coverage": tactic_coverage,
        "trend": trend,
        "journal": [
            {"seq": r.seq, "event_type": r.event_type, "actor": r.actor_label,
             "client_id": str(r.client_id) if r.client_id else None,
             "created_at": r.created_at.isoformat() if r.created_at else None}
            for r in jrows
        ],
    }


@router.get("/cockpit")
async def cockpit(
    client_id: list[str] = Query(default=[]),
    ctx: SecurityContext = Depends(require("attack_steps", Action.L)),
):
    async with rls_session(
        user_id=ctx.user_id, role=ctx.role, client_scope=ctx.client_scope
    ) as s:
        return await compute_cockpit(
            s, client_id=client_id,
            can_read_journal=allowed(ctx.role, "journal", Action.L),
        )


async def compute_applications_coverage(
    s, client_id: str | Sequence[str] | None = None
) -> list[dict]:
    """Couverture par application : vulnérabilités liées (total/hautes/ouvertes) et
    présence dans un périmètre d'audit. Le lien app↔vuln/audit est un tableau natif
    d'identifiants (uuid[]) → rapprochement par `application.id = ANY(...)`.

    `client_id` restreint au périmètre client sélectionné (scalaire ou séquence).
    """
    cids = as_client_ids(client_id)
    rows = (await s.execute(text(
        """
        SELECT a.id, a.client_id, a.nom, a.code, a.criticite, a.exposition, a.contact_metier,
               a.stack, a.type, a.statut, a.tlp, a.version, a.url, a.valeur_metier, a.tags,
          (SELECT count(*) FROM vulnerability v WHERE v.deleted_at IS NULL
             AND a.id = ANY(v.applications)) AS vuln_total,
          (SELECT count(*) FROM vulnerability v WHERE v.deleted_at IS NULL
             AND a.id = ANY(v.applications)
             AND lower(v.severite) IN ('critique','haute')) AS vuln_high,
          (SELECT count(*) FROM vulnerability v WHERE v.deleted_at IS NULL
             AND a.id = ANY(v.applications)
             AND v.statut NOT IN {closed}) AS vuln_open,
          EXISTS(SELECT 1 FROM audit au WHERE au.deleted_at IS NULL
             AND a.id = ANY(au.applications)) AS audited
        FROM application a
        WHERE a.deleted_at IS NULL{cf}
        ORDER BY a.nom
        """.replace("{cf}", " AND a.client_id = ANY(CAST(:cids AS uuid[]))" if cids else "")
           .replace("{closed}", _CLOSED_VULN_SQL)
    ), ({"cids": cids} if cids else {}))).mappings().all()
    out = []
    for r in rows:
        d = dict(r)
        d["id"] = str(r["id"])
        d["client_id"] = str(r["client_id"]) if r["client_id"] is not None else None
        out.append(d)
    return out


@router.get("/applications-coverage")
async def applications_coverage(
    client_id: list[str] = Query(default=[]),
    ctx: SecurityContext = Depends(require("applications", Action.L)),
):
    async with rls_session(
        user_id=ctx.user_id, role=ctx.role, client_scope=ctx.client_scope
    ) as s:
        return {"items": await compute_applications_coverage(s, client_id=client_id)}


async def compute_application_posture(s, application_id: str) -> dict:
    """Posture Purple Team agrégée pour UNE application (mini-cockpit du drawer).

    Le lien app↔audit / app↔vuln est un tableau natif d'identifiants (uuid[]) → on
    rapproche par `<app> = ANY(audit.applications)`. Les étapes d'attaque n'ont pas de
    colonne application : on ponte `app → audits de l'app → exercices → étapes`.

    Comme le cockpit global, taux de détection / angles morts / couverture par tactique
    sont mesurés sur le POOL du dernier run de chaque audit de l'application ; la tendance
    porte, elle, sur les 5 derniers exercices Purple (un point par exercice). Le
    cloisonnement RLS est déjà porté par la session.
    """
    p = {"aid": application_id}
    # Audits de l'application (sous-requête réutilisée partout).
    app_audits = (
        "SELECT id FROM audit WHERE deleted_at IS NULL "
        "AND CAST(:aid AS uuid) = ANY(applications)"
    )
    # Pool « dernier run par audit » de l'application (même critère que le cockpit).
    last_run_pool = (
        "SELECT DISTINCT ON (audit_id) id FROM purple_exercise "
        f"WHERE deleted_at IS NULL AND audit_id IN ({app_audits}) "
        "ORDER BY audit_id, coalesce(date, created_at::date) DESC, created_at DESC"
    )

    # ── Posture (verdicts) sur le dernier run de chaque audit ──────────────────
    verdict_rows = (await s.execute(text(
        "SELECT verdict, count(*) c FROM attack_step "
        f"WHERE exercise_id IN ({last_run_pool}) GROUP BY verdict"
    ), p)).all()
    verdicts = {r.verdict: r.c for r in verdict_rows}
    tested = sum(v for k, v in verdicts.items() if k != "not_tested")
    caught = sum(verdicts.get(k, 0) for k in _CAUGHT)
    blind = verdicts.get("no_telemetry", 0)
    detection_rate = round(caught / tested * 100) if tested else None

    # ── Couverture par tactique MITRE (même pool) ──────────────────────────────
    tac_rows = (await s.execute(text(
        "SELECT r.tactic, a.technique, "
        " bool_or(a.verdict IN ('prevented','alerted','logged')) AS detected "
        "FROM attack_step a JOIN ref_attack_technique r ON r.ext_id = a.technique "
        "WHERE a.technique IS NOT NULL AND a.verdict != 'not_tested' "
        f"AND a.exercise_id IN ({last_run_pool}) "
        "GROUP BY r.tactic, a.technique"
    ), p)).all()
    by_tac: dict[str, dict] = {}
    for r in tac_rows:
        e = by_tac.setdefault(r.tactic or "non-mappée", {"tot": 0, "det": 0})
        e["tot"] += 1
        if r.detected:
            e["det"] += 1

    def _tac_rank(t: str) -> int:
        return _TACTIC_ORDER.index(t) if t in _TACTIC_ORDER else len(_TACTIC_ORDER)

    tactic_coverage = [
        {
            "tactic": t, "total": v["tot"], "detected": v["det"],
            "state": ("detected" if v["det"] == v["tot"] else
                      "gap" if v["det"] == 0 else "partial"),
        }
        for t, v in sorted(by_tac.items(), key=lambda kv: _tac_rank(kv[0]))
    ]

    # ── Techniques ATT&CK jouées sur l'application (tous exercices) ─────────────
    # Alimente la matrice ATT&CK complète du drawer (couverture, pas seulement dernier run).
    tech_rows = (await s.execute(text(
        "SELECT DISTINCT technique FROM attack_step WHERE technique IS NOT NULL "
        f"AND exercise_id IN (SELECT id FROM purple_exercise "
        f"WHERE deleted_at IS NULL AND audit_id IN ({app_audits}))"
    ), p)).all()
    techniques = sorted(r.technique for r in tech_rows)

    # ── Compteurs ──────────────────────────────────────────────────────────────
    audit_total = (await s.execute(text(
        f"SELECT count(*) FROM ({app_audits}) x"
    ), p)).scalar_one()
    exercise_total = (await s.execute(text(
        f"SELECT count(*) FROM purple_exercise WHERE deleted_at IS NULL AND audit_id IN ({app_audits})"
    ), p)).scalar_one()
    vuln_critical_active = (await s.execute(text(
        "SELECT count(*) FROM vulnerability WHERE deleted_at IS NULL "
        "AND CAST(:aid AS uuid) = ANY(applications) AND lower(severite) = 'critique' "
        f"AND statut NOT IN {_CLOSED_VULN_SQL}"
    ), p)).scalar_one()

    # ── Tendance : les 5 derniers exercices Purple (un point par exercice) ──────
    ex5 = (await s.execute(text(
        "SELECT id, run_number, coalesce(date, created_at::date) AS d, nom "
        f"FROM purple_exercise WHERE deleted_at IS NULL AND audit_id IN ({app_audits}) "
        "ORDER BY coalesce(date, created_at::date) DESC, created_at DESC LIMIT 5"
    ), p)).all()
    trend: list[dict] = []
    # Posture segmentée du SEUL exercice le plus récent (ex5 trié date DESC → ex5[0]).
    posture_last_exercise = None
    if ex5:
        exids = [str(r.id) for r in ex5]
        vr = (await s.execute(text(
            "SELECT exercise_id, verdict, count(*) c FROM attack_step "
            "WHERE exercise_id = ANY(CAST(:exids AS uuid[])) GROUP BY exercise_id, verdict"
        ), {"exids": exids})).all()
        vd_by_ex: dict[str, dict] = {}
        for r in vr:
            vd_by_ex.setdefault(str(r.exercise_id), {})[r.verdict] = r.c
        for r in reversed(ex5):  # ordre chronologique (ancien → récent) pour l'axe
            vd = vd_by_ex.get(str(r.id), {})
            t_n = sum(v for k, v in vd.items() if k != "not_tested")
            c_n = sum(vd.get(k, 0) for k in _CAUGHT)
            trend.append({
                "exercise_id": str(r.id), "run_number": r.run_number,
                "date": r.d.isoformat() if r.d else None, "nom": r.nom,
                "tested": t_n, "caught": c_n,
                "pct": round(c_n / t_n * 100) if t_n else 0,
            })
        last = ex5[0]
        vd = vd_by_ex.get(str(last.id), {})
        t_n = sum(v for k, v in vd.items() if k != "not_tested")
        c_n = sum(vd.get(k, 0) for k in _CAUGHT)
        posture_last_exercise = {
            "verdicts": vd, "tested": t_n, "caught": c_n,
            "blind": vd.get("no_telemetry", 0),
            "pct": round(c_n / t_n * 100) if t_n else None,
            "exercise": {
                "nom": last.nom,
                "date": last.d.isoformat() if last.d else None,
                "run_number": last.run_number,
            },
        }

    # ── Top 5 audits réalisés (avec auditeur + taux de détection du dernier run) ─
    aud_rows = (await s.execute(text(
        "SELECT id, nom, categorie, auditeurs, "
        "coalesce(date_fin, date_debut, created_at::date) AS d "
        "FROM audit WHERE deleted_at IS NULL AND CAST(:aid AS uuid) = ANY(applications) "
        "ORDER BY coalesce(date_fin, date_debut, created_at::date) DESC LIMIT 5"
    ), p)).all()
    # Détection par audit = caught/tested sur son dernier run.
    lr_rows = (await s.execute(text(
        "SELECT DISTINCT ON (audit_id) audit_id, id FROM purple_exercise "
        f"WHERE deleted_at IS NULL AND audit_id IN ({app_audits}) "
        "ORDER BY audit_id, coalesce(date, created_at::date) DESC, created_at DESC"
    ), p)).all()
    lr_by_audit = {str(r.audit_id): str(r.id) for r in lr_rows}
    lr_verdicts: dict[str, dict] = {}
    if lr_rows:
        lr_exids = [str(r.id) for r in lr_rows]
        vr = (await s.execute(text(
            "SELECT exercise_id, verdict, count(*) c FROM attack_step "
            "WHERE exercise_id = ANY(CAST(:exids AS uuid[])) GROUP BY exercise_id, verdict"
        ), {"exids": lr_exids})).all()
        for r in vr:
            lr_verdicts.setdefault(str(r.exercise_id), {})[r.verdict] = r.c

    def _audit_detection(audit_id) -> int | None:
        exid = lr_by_audit.get(str(audit_id))
        vd = lr_verdicts.get(exid or "", {})
        t_n = sum(v for k, v in vd.items() if k != "not_tested")
        c_n = sum(vd.get(k, 0) for k in _CAUGHT)
        return round(c_n / t_n * 100) if t_n else None

    # Résolution des noms d'auditeurs (uuid[] → ressource.nom).
    res_ids = sorted({str(u) for r in aud_rows for u in (r.auditeurs or [])})
    res_map: dict[str, str] = {}
    if res_ids:
        rr = (await s.execute(text(
            "SELECT id, nom FROM ressource WHERE id = ANY(CAST(:ids AS uuid[]))"
        ), {"ids": res_ids})).all()
        res_map = {str(r.id): r.nom for r in rr}
    top_audits = [
        {
            "id": str(r.id), "nom": r.nom, "categorie": r.categorie,
            "date": r.d.isoformat() if r.d else None,
            "detection_rate": _audit_detection(r.id),
            "auditeurs": [res_map[str(u)] for u in (r.auditeurs or []) if str(u) in res_map],
        }
        for r in aud_rows
    ]

    # ── Vulnérabilités actives (les plus récentes en tête) ─────────────────────
    vuln_rows = (await s.execute(text(
        "SELECT id, titre, severite, statut, sla_niveau, sla_echeance, created_at "
        "FROM vulnerability WHERE deleted_at IS NULL AND CAST(:aid AS uuid) = ANY(applications) "
        f"AND statut NOT IN {_CLOSED_VULN_SQL} "
        "ORDER BY created_at DESC"
    ), p)).all()
    active_vulns = [
        {
            "id": str(r.id), "titre": r.titre, "severite": r.severite, "statut": r.statut,
            "sla_niveau": r.sla_niveau,
            "sla_echeance": r.sla_echeance.isoformat() if r.sla_echeance else None,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in vuln_rows
    ]

    return {
        "kpis": {
            "detection_rate": detection_rate,
            "blind_spots": blind,
            "vuln_critical_active": vuln_critical_active,
            "audits": audit_total,
            "exercises": exercise_total,
        },
        "posture": {"verdicts": verdicts, "tested": tested, "caught": caught},
        "posture_last_exercise": posture_last_exercise,
        "tactic_coverage": tactic_coverage,
        "techniques": techniques,
        "trend": trend,
        "top_audits": top_audits,
        "active_vulns": active_vulns,
    }


@router.get("/application/{application_id}")
async def application_posture(
    application_id: str,
    ctx: SecurityContext = Depends(require("applications", Action.L)),
):
    """Posture agrégée d'une application (KPI, couverture MITRE, tendance, top audits,
    vulnérabilités actives). Le cloisonnement RLS garantit qu'une application hors
    périmètre ne renvoie aucune donnée.
    """
    async with rls_session(
        user_id=ctx.user_id, role=ctx.role, client_scope=ctx.client_scope
    ) as s:
        return await compute_application_posture(s, application_id)


@router.get("/scenario-usage/{scenario_id}")
async def scenario_usage(
    scenario_id: str,
    ctx: SecurityContext = Depends(require("scenarios", Action.L)),
):
    """Contexte d'usage d'un scénario : audits/applications/clients/exercices qui le
    référencent, et couverture (détection/angles morts) mesurée sur ces exercices pour
    les techniques du scénario.

    Les scénarios sont une bibliothèque globale, mais les audits sont cloisonnés : chacun
    ne voit que les usages de son périmètre RLS.
    """
    async with rls_session(
        user_id=ctx.user_id, role=ctx.role, client_scope=ctx.client_scope
    ) as s:
        scen = (await s.execute(text(
            "SELECT techniques FROM scenario WHERE id = :sid AND deleted_at IS NULL"
        ), {"sid": scenario_id})).first()
        techniques = list(scen.techniques or []) if scen else []

        audit_rows = (await s.execute(text(
            "SELECT a.id, a.nom, a.statut, a.client_id, a.applications, o.nom AS client_nom "
            "FROM audit a JOIN organisation o ON o.id = a.client_id "
            "WHERE a.deleted_at IS NULL AND a.scenario_id = :sid "
            "ORDER BY a.created_at DESC"
        ), {"sid": scenario_id})).all()
        audit_ids = [str(r.id) for r in audit_rows]

        app_ids = sorted({str(a) for r in audit_rows for a in (r.applications or [])})
        app_rows = []
        if app_ids:
            app_rows = (await s.execute(text(
                "SELECT id, nom FROM application WHERE id = ANY(CAST(:ids AS uuid[])) AND deleted_at IS NULL"
            ), {"ids": app_ids})).all()

        exercice_rows = []
        if audit_ids:
            exercice_rows = (await s.execute(text(
                "SELECT id, nom, statut, audit_id FROM purple_exercise "
                "WHERE audit_id = ANY(CAST(:ids AS uuid[])) AND deleted_at IS NULL ORDER BY created_at DESC"
            ), {"ids": audit_ids})).all()
        exercice_ids = [str(r.id) for r in exercice_rows]

        # Couverture : meilleur verdict par technique du scénario, sur les étapes des
        # exercices liés (mêmes rangs que /analytics/attack-matrix, pour cohérence).
        covered = gaps = 0
        if techniques and exercice_ids:
            verdict_rows = (await s.execute(text(
                "SELECT technique, verdict FROM attack_step "
                "WHERE exercise_id = ANY(CAST(:ids AS uuid[])) AND technique = ANY(:techs)"
            ), {"ids": exercice_ids, "techs": techniques})).all()
            best: dict[str, str] = {}
            rank = {"prevented": 0, "alerted": 1, "logged": 2, "no_telemetry": 3, "not_tested": 4}
            for r in verdict_rows:
                cur = best.get(r.technique)
                if cur is None or rank.get(r.verdict, 9) < rank.get(cur, 9):
                    best[r.technique] = r.verdict
            for tq in techniques:
                v = best.get(tq)
                if v in ("prevented", "alerted", "logged"):
                    covered += 1
                elif v is not None:
                    gaps += 1  # jouée (no_telemetry) mais non détectée

    return {
        "scenario_id": scenario_id,
        "audits": [
            {"id": str(r.id), "nom": r.nom, "statut": r.statut,
             "client_id": str(r.client_id), "client_nom": r.client_nom}
            for r in audit_rows
        ],
        "clients": sorted({r.client_nom for r in audit_rows}),
        "applications": [{"id": str(r.id), "nom": r.nom} for r in app_rows],
        "exercices": [
            {"id": str(r.id), "nom": r.nom, "statut": r.statut, "audit_id": str(r.audit_id)}
            for r in exercice_rows
        ],
        "coverage": {
            "total": len(techniques), "covered": covered, "gaps": gaps,
            "covered_pct": round(covered / len(techniques) * 100) if techniques else 0,
        },
    }


async def compute_ressources(
    s: AsyncSession,
    org_ids: list[str] | None = None,
    types: list[str] | None = None,
    roles: list[str] | None = None,
) -> dict:
    """Agrégats de la page Ressources : effectif total, répartition par type et par rôle,
    couverture des organisations. Les filtres (organisation / type / rôle) narrowent à
    l'intérieur du périmètre RLS et reflètent les filtres du tableau côté UI. Les valeurs
    sont toujours paramétrées ; seuls des fragments de clause figés sont interpolés.
    """
    clauses = ["deleted_at IS NULL"]
    params: dict = {}
    if org_ids:
        clauses.append("organisation_id = ANY(CAST(:orgs AS uuid[]))")
        params["orgs"] = list(org_ids)
    if types:
        clauses.append("type = ANY(:types)")
        params["types"] = list(types)
    if roles:
        clauses.append("role = ANY(:roles)")
        params["roles"] = list(roles)
    where = " AND ".join(clauses)

    total = (await s.execute(text(
        f"SELECT count(*) FROM ressource WHERE {where}"
    ), params)).scalar_one()

    by_type = {r.type: r.c for r in (await s.execute(text(
        f"SELECT type, count(*) c FROM ressource WHERE {where} AND type IS NOT NULL GROUP BY type"
    ), params)).all()}

    by_role = {r.role: r.c for r in (await s.execute(text(
        f"SELECT role, count(*) c FROM ressource WHERE {where} AND role IS NOT NULL GROUP BY role"
    ), params)).all()}

    covered = (await s.execute(text(
        f"SELECT count(DISTINCT organisation_id) FROM ressource WHERE {where}"
    ), params)).scalar_one()

    # Dénominateur du parc : toutes les organisations du périmètre RLS, indépendant des
    # filtres ressource (couverture = orgs représentées / orgs du périmètre).
    orgs_total = (await s.execute(text(
        "SELECT count(*) FROM organisation WHERE deleted_at IS NULL"
    ))).scalar_one()

    return {
        "total": total,
        "by_type": by_type,
        "by_role": by_role,
        "organisations": {"total": orgs_total, "covered": covered},
    }


@router.get("/ressources")
async def ressources_stats(
    organisation_id: list[str] = Query(default=[]),
    types: list[str] = Query(default=[], alias="type"),
    roles: list[str] = Query(default=[], alias="role"),
    ctx: SecurityContext = Depends(require("ressources", Action.L)),
):
    async with rls_session(
        user_id=ctx.user_id, role=ctx.role, client_scope=ctx.client_scope
    ) as s:
        return await compute_ressources(s, organisation_id, types, roles)


async def compute_organisations(
    s: AsyncSession,
    roles: list[str] | None = None,
    statuts: list[str] | None = None,
    secteurs: list[str] | None = None,
    tlps: list[str] | None = None,
    org_ids: list[str] | None = None,
) -> dict:
    """Agrégats de la page Organisations : effectif du parc, répartition par rôle /
    statut / secteur / TLP, et couverture transverse (organisations rattachées à au moins
    un audit, une application, une ressource). Les filtres (organisation / rôle / statut /
    secteur / TLP) narrowent à l'intérieur du périmètre RLS et reflètent le périmètre
    client du header ainsi que les filtres du tableau côté UI.
    Les valeurs sont toujours paramétrées ; seuls des fragments de clause figés sont
    interpolés. L'organisation est aliasée `o` pour la corrélation des sous-requêtes EXISTS.
    """
    clauses = ["o.deleted_at IS NULL"]
    params: dict = {}
    if org_ids:
        clauses.append("o.id = ANY(CAST(:orgs AS uuid[]))")
        params["orgs"] = list(org_ids)
    if roles:
        clauses.append("o.role = ANY(:roles)")
        params["roles"] = list(roles)
    if statuts:
        clauses.append("o.statut = ANY(:statuts)")
        params["statuts"] = list(statuts)
    if secteurs:
        clauses.append("o.secteur = ANY(:secteurs)")
        params["secteurs"] = list(secteurs)
    if tlps:
        clauses.append("o.tlp_defaut = ANY(:tlps)")
        params["tlps"] = list(tlps)
    where = " AND ".join(clauses)

    total = (await s.execute(text(
        f"SELECT count(*) FROM organisation o WHERE {where}"
    ), params)).scalar_one()

    by_role = {r.role: r.c for r in (await s.execute(text(
        f"SELECT o.role, count(*) c FROM organisation o WHERE {where} AND o.role IS NOT NULL GROUP BY o.role"
    ), params)).all()}

    by_statut = {r.statut: r.c for r in (await s.execute(text(
        f"SELECT o.statut, count(*) c FROM organisation o WHERE {where} AND o.statut IS NOT NULL GROUP BY o.statut"
    ), params)).all()}

    by_secteur = {r.secteur: r.c for r in (await s.execute(text(
        f"SELECT o.secteur, count(*) c FROM organisation o WHERE {where} AND o.secteur IS NOT NULL GROUP BY o.secteur"
    ), params)).all()}

    by_tlp = {r.tlp_defaut: r.c for r in (await s.execute(text(
        f"SELECT o.tlp_defaut, count(*) c FROM organisation o WHERE {where} "
        "AND o.tlp_defaut IS NOT NULL GROUP BY o.tlp_defaut"
    ), params)).all()}

    # Couverture transverse : organisations (du périmètre filtré) rattachées à au moins
    # un audit / une application / une ressource. La RLS filtre déjà les tables liées au
    # même périmètre client ; EXISTS corrélé, jamais de fuite hors scope.
    audited = (await s.execute(text(
        f"SELECT count(*) FROM organisation o WHERE {where} "
        "AND EXISTS (SELECT 1 FROM audit a WHERE a.client_id = o.id AND a.deleted_at IS NULL)"
    ), params)).scalar_one()

    with_apps = (await s.execute(text(
        f"SELECT count(*) FROM organisation o WHERE {where} "
        "AND EXISTS (SELECT 1 FROM application ap WHERE ap.client_id = o.id AND ap.deleted_at IS NULL)"
    ), params)).scalar_one()

    with_ress = (await s.execute(text(
        f"SELECT count(*) FROM organisation o WHERE {where} "
        "AND EXISTS (SELECT 1 FROM ressource r WHERE r.organisation_id = o.id AND r.deleted_at IS NULL)"
    ), params)).scalar_one()

    return {
        "total": total,
        "by_role": by_role,
        "by_statut": by_statut,
        "by_secteur": by_secteur,
        "by_tlp": by_tlp,
        "coverage": {"audited": audited, "with_apps": with_apps, "with_ress": with_ress},
    }


@router.get("/organisations")
async def organisations_stats(
    roles: list[str] = Query(default=[], alias="role"),
    statuts: list[str] = Query(default=[], alias="statut"),
    secteurs: list[str] = Query(default=[], alias="secteur"),
    tlps: list[str] = Query(default=[], alias="tlp"),
    organisation_id: list[str] = Query(default=[]),
    ctx: SecurityContext = Depends(require("organisations", Action.L)),
):
    async with rls_session(
        user_id=ctx.user_id, role=ctx.role, client_scope=ctx.client_scope
    ) as s:
        return await compute_organisations(s, roles, statuts, secteurs, tlps, organisation_id)


async def compute_audits(
    s: AsyncSession,
    org_ids: list[str] | None = None,
    app_ids: list[str] | None = None,
    categories: list[str] | None = None,
    statuts: list[str] | None = None,
    types: list[str] | None = None,
    priorites: list[str] | None = None,
    tlps: list[str] | None = None,
) -> dict:
    """Agrégats de la page Audits : total des engagements, répartition par statut /
    catégorie / priorité, et couverture des organisations (clients ayant au moins un
    audit dans le périmètre filtré). Les filtres (organisation / application / catégorie /
    statut / type / priorité / TLP) narrowent à l'intérieur du périmètre RLS et reflètent
    les filtres du tableau côté UI. Les valeurs sont toujours paramétrées ; seuls des
    fragments de clause figés sont interpolés. Le lien audit↔application est un tableau
    natif d'identifiants (uuid[]) → recouvrement `applications && :apps`.
    """
    clauses = ["deleted_at IS NULL"]
    params: dict = {}
    if org_ids:
        clauses.append("client_id = ANY(CAST(:orgs AS uuid[]))")
        params["orgs"] = list(org_ids)
    if app_ids:
        clauses.append("applications && CAST(:apps AS uuid[])")
        params["apps"] = list(app_ids)
    if categories:
        clauses.append("categorie = ANY(:cats)")
        params["cats"] = list(categories)
    if statuts:
        clauses.append("statut = ANY(:statuts)")
        params["statuts"] = list(statuts)
    if types:
        clauses.append("type_test = ANY(:types)")
        params["types"] = list(types)
    if priorites:
        clauses.append("priorite = ANY(:prios)")
        params["prios"] = list(priorites)
    if tlps:
        clauses.append("tlp = ANY(:tlps)")
        params["tlps"] = list(tlps)
    where = " AND ".join(clauses)

    total = (await s.execute(text(
        f"SELECT count(*) FROM audit WHERE {where}"
    ), params)).scalar_one()

    by_statut = {r.statut: r.c for r in (await s.execute(text(
        f"SELECT statut, count(*) c FROM audit WHERE {where} AND statut IS NOT NULL GROUP BY statut"
    ), params)).all()}

    by_categorie = {r.categorie: r.c for r in (await s.execute(text(
        f"SELECT categorie, count(*) c FROM audit WHERE {where} AND categorie IS NOT NULL GROUP BY categorie"
    ), params)).all()}

    by_priorite = {r.priorite: r.c for r in (await s.execute(text(
        f"SELECT priorite, count(*) c FROM audit WHERE {where} AND priorite IS NOT NULL GROUP BY priorite"
    ), params)).all()}

    covered = (await s.execute(text(
        f"SELECT count(DISTINCT client_id) FROM audit WHERE {where}"
    ), params)).scalar_one()

    # Dénominateur du parc : toutes les organisations du périmètre RLS, indépendant des
    # filtres audit (couverture = clients audités / organisations du périmètre).
    orgs_total = (await s.execute(text(
        "SELECT count(*) FROM organisation WHERE deleted_at IS NULL"
    ))).scalar_one()

    return {
        "total": total,
        "by_statut": by_statut,
        "by_categorie": by_categorie,
        "by_priorite": by_priorite,
        "organisations": {"total": orgs_total, "covered": covered},
    }


@router.get("/audits")
async def audits_stats(
    organisation_id: list[str] = Query(default=[]),
    application_id: list[str] = Query(default=[], alias="application"),
    categories: list[str] = Query(default=[], alias="categorie"),
    statuts: list[str] = Query(default=[], alias="statut"),
    types: list[str] = Query(default=[], alias="type"),
    priorites: list[str] = Query(default=[], alias="priorite"),
    tlps: list[str] = Query(default=[], alias="tlp"),
    ctx: SecurityContext = Depends(require("audits", Action.L)),
):
    async with rls_session(
        user_id=ctx.user_id, role=ctx.role, client_scope=ctx.client_scope
    ) as s:
        return await compute_audits(
            s, organisation_id, application_id, categories, statuts, types, priorites, tlps,
        )
