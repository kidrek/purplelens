"""Tickets de détection — liste enrichie de son rattachement Purple.

Un ticket naît d'un angle mort : `source_attack_step_id` pointe l'étape d'attaque restée
sans télémétrie, donc — de proche en proche — l'exercice Purple, son numéro de RUN,
l'audit et les applications ciblées. Le CRUD générique (`/api/tickets`) ne rend que les
colonnes de `detection_ticket` : la liste ne pouvait ni afficher ni filtrer sur cette
origine, qui est pourtant la raison d'être de l'entité.

Cette route fait la jointure une fois côté serveur, sur le modèle de
`/api/vulnerabilities-enriched`. Les quatre tables portent `client_id` et sont sous RLS
forcée : aucun filtre client n'est écrit ici, le cloisonnement est celui de la session.
Les jointures sont des LEFT JOIN — un ticket dont l'étape source a disparu (ou n'a jamais
été renseignée) doit rester visible, avec un rattachement vide.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import text

from app.db.session import rls_session
from app.security.context import SecurityContext
from app.security.matrix import Action
from app.security.rbac import require

router = APIRouter(prefix="/api", tags=["tickets"])

_LIST_SQL = """
SELECT t.id, t.client_id, t.reference, t.technique_attack, t.mesure_d3fend,
       t.description, t.priorite, t.statut, t.regle_titre, t.regle,
       t.gap_decouvert_le, t.valide_par, t.valide_le, t.created_at, t.updated_at,
       t.source_attack_step_id,
       s.titre AS step_titre, s.ordre AS step_ordre, s.verdict AS step_verdict,
       e.id AS exercise_id, e.nom AS exercise_nom, e.run_number,
       e.date AS exercise_date,
       a.id AS audit_id, a.nom AS audit_nom, a.applications
FROM detection_ticket t
LEFT JOIN attack_step s     ON s.id = t.source_attack_step_id
LEFT JOIN purple_exercise e ON e.id = s.exercise_id AND e.deleted_at IS NULL
LEFT JOIN audit a           ON a.id = e.audit_id AND a.deleted_at IS NULL
WHERE t.deleted_at IS NULL
ORDER BY t.period DESC NULLS LAST, t.seq DESC NULLS LAST, t.created_at DESC
"""

# Colonnes uuid à rendre en chaîne (JSON) ; `id` et `client_id` sont toujours présents.
_UUID_KEYS = (
    "id", "client_id", "source_attack_step_id", "exercise_id", "audit_id", "valide_par",
)
# Colonnes date/horodatage à sérialiser en ISO-8601.
_DATE_KEYS = (
    "gap_decouvert_le", "valide_le", "created_at", "updated_at", "exercise_date",
)


async def compute_tickets(s) -> list[dict]:
    """Lignes enrichies visibles dans la session fournie (cloisonnement = celui de `s`).

    Séparée de la route pour être testable sans passer par HTTP, comme
    `compute_organisations` côté analytics.
    """
    rows = (await s.execute(text(_LIST_SQL))).mappings().all()
    items = []
    for r in rows:
        d = dict(r)
        for k in _UUID_KEYS:
            d[k] = str(r[k]) if r[k] else None
        for k in _DATE_KEYS:
            d[k] = r[k].isoformat() if r[k] else None
        d["mesure_d3fend"] = list(r["mesure_d3fend"] or [])
        d["applications"] = [str(a) for a in (r["applications"] or [])]
        items.append(d)
    return items


@router.get("/tickets-enriched")
async def list_enriched(ctx: SecurityContext = Depends(require("tickets", Action.L))):
    """Tickets du périmètre avec leur exercice Purple, RUN, audit et applications."""
    async with rls_session(
        user_id=ctx.user_id, role=ctx.role, client_scope=ctx.client_scope
    ) as s:
        return {"items": await compute_tickets(s)}
