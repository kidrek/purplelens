"""Tickets de détection — liste enrichie (/api/tickets-enriched) et chronologie.

Vérifie ce que le CRUD générique ne pouvait pas donner : le rattachement
`ticket → étape d'attaque → exercice Purple → audit`, et le fait qu'un ticket orphelin
(sans étape source) reste visible. Étanchéité RLS contrôlée sur un second client.

Couvre aussi les deux horodatages dérivés côté serveur de la section « Chronologie » du
tiroir : `gap_decouvert_le` (posé à la création depuis l'étape source) et
`valide_le`/`valide_par` (posés à la clôture, effacés à la réouverture). Aucun des deux
n'est `writable` côté client — c'est le serveur qui date.
"""
from __future__ import annotations

import os
import uuid
from datetime import UTC, date, datetime

import pytest

pytest.importorskip("asyncpg")
pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL requis")

_INS_ORG = (
    "INSERT INTO organisation (id,nom,code,role,statut,created_at,updated_at) "
    "VALUES (:id,:nom,:code,'client','actif',now(),now())"
)
_INS_APP = (
    "INSERT INTO application (id,client_id,nom,code,created_at,updated_at) "
    "VALUES (:id,:org,'App tickets','TKAPP',now(),now())"
)
_INS_AUDIT = (
    "INSERT INTO audit (id,client_id,nom,categorie,applications,created_at,updated_at) "
    "VALUES (:id,:org,'Audit tickets','pentest',CAST(:apps AS uuid[]),now(),now())"
)
_INS_EXO = (
    "INSERT INTO purple_exercise (id,audit_id,client_id,nom,run_number,statut,created_at,updated_at) "
    "VALUES (:id,:audit,:org,'PURPL_202606-01_TK_TKAPP',:run,'termine',now(),now())"
)
# Variante datée : la date de l'exercice sert de repli quand l'étape n'est pas horodatée.
_INS_EXO_DATED = (
    "INSERT INTO purple_exercise (id,audit_id,client_id,nom,run_number,statut,date,created_at,updated_at) "
    "VALUES (:id,:audit,:org,'PURPL_202606-01_TK_TKAPP',:run,'termine',:d,now(),now())"
)
_INS_STEP = (
    "INSERT INTO attack_step (id,exercise_id,client_id,ordre,technique,titre,verdict,created_at,updated_at) "
    "VALUES (:id,:exo,:org,4,'T1041','Exfiltration C2','no_telemetry',now(),now())"
)
_INS_STEP_TS = (
    "INSERT INTO attack_step (id,exercise_id,client_id,ordre,technique,titre,verdict,"
    " horodatage,created_at,updated_at) "
    "VALUES (:id,:exo,:org,4,'T1041','Exfiltration C2','no_telemetry',:ts,now(),now())"
)
# `valide_par` est une FK vers app_user : l'acteur doit exister pour que la clôture passe.
_INS_USER = (
    "INSERT INTO app_user (id,email,display_name,role,client_scope,status,mfa_enrolled,"
    " created_at,updated_at) "
    "VALUES (:id,:email,'Valideur tickets','auditeur','{}','active',false,now(),now())"
)
_INS_TICKET = (
    "INSERT INTO detection_ticket "
    "(id,client_id,reference,period,seq,source_attack_step_id,technique_attack,"
    " mesure_d3fend,priorite,statut,regle_titre,regle,created_at,updated_at) "
    "VALUES (:id,:org,:ref,'202606',:seq,:step,'T1041',CAST(:d3f AS jsonb),"
    " 'P1','ouvert',:titre,:regle,now(),now())"
)


@pytest.fixture(autouse=True)
async def _dispose_engine_between_tests():
    from app.db.session import engine
    try:
        await engine.dispose()
    except Exception:  # noqa: BLE001
        pass
    yield
    try:
        await engine.dispose()
    except Exception:  # noqa: BLE001
        pass


async def _cleanup(orgs, users=()):
    from sqlalchemy import text

    from app.db.session import service_session
    async with service_session("admin_service") as s:
        # Ordre imposé par les FK : ticket → étape → exercice → audit → application → org.
        for tbl in ("detection_ticket", "vulnerability", "attack_step", "purple_exercise",
                    "audit", "application"):
            col = "client_id"
            await s.execute(
                text(f"DELETE FROM {tbl} WHERE {col} = ANY(CAST(:ids AS uuid[]))"),
                {"ids": orgs},
            )
        await s.execute(
            text("DELETE FROM organisation WHERE id = ANY(CAST(:ids AS uuid[]))"), {"ids": orgs}
        )
        # Après les tickets/vulnérabilités : ce sont eux qui référencent `valide_par`.
        if users:
            await s.execute(
                text("DELETE FROM app_user WHERE id = ANY(CAST(:ids AS uuid[]))"),
                {"ids": list(users)},
            )
        await s.commit()


async def _make_chain(*, step_ts=None, exo_date=None):
    """Chaîne minimale org → application → audit → exercice → étape en angle mort.

    Renvoie les identifiants plus celui d'un utilisateur valideur. `step_ts` horodate
    l'étape, `exo_date` date l'exercice : les deux sources de `gap_decouvert_le`.
    """
    from sqlalchemy import text

    from app.db.session import service_session

    ids = {k: str(uuid.uuid4()) for k in ("org", "app", "audit", "exo", "step", "user")}
    suffix = uuid.uuid4().hex[:6]
    async with service_session("admin_service") as s:
        await s.execute(text(_INS_ORG),
                        {"id": ids["org"], "nom": f"Org chrono {suffix}", "code": f"TKC{suffix[:3]}"})
        await s.execute(text(_INS_APP), {"id": ids["app"], "org": ids["org"]})
        await s.execute(text(_INS_AUDIT),
                        {"id": ids["audit"], "org": ids["org"], "apps": [ids["app"]]})
        if exo_date is None:
            await s.execute(text(_INS_EXO),
                            {"id": ids["exo"], "audit": ids["audit"], "org": ids["org"], "run": 1})
        else:
            await s.execute(text(_INS_EXO_DATED),
                            {"id": ids["exo"], "audit": ids["audit"], "org": ids["org"],
                             "run": 1, "d": exo_date})
        step_sql = _INS_STEP if step_ts is None else _INS_STEP_TS
        await s.execute(text(step_sql),
                        {"id": ids["step"], "exo": ids["exo"], "org": ids["org"], "ts": step_ts})
        await s.execute(text(_INS_USER),
                        {"id": ids["user"], "email": f"chrono-{suffix}@purple.local"})
        await s.commit()
    return ids


async def _create_ticket(ids, **extra):
    """Crée un ticket via le service générique, comme le fait la route POST /api/tickets."""
    from app.api import service
    from app.api.registry import REGISTRY
    from app.db.session import rls_session

    payload = {
        "client_id": ids["org"],
        "source_attack_step_id": ids["step"],
        "technique_attack": "T1041",
        "priorite": "P1",
        **extra,
    }
    async with rls_session(
        user_id=ids["user"], role="auditeur", client_scope=[ids["org"]]
    ) as s:
        obj = await service.create_entity(
            s, REGISTRY["tickets"], payload, actor_id=ids["user"]
        )
        await s.flush()
        return {"id": str(obj.id), "gap_decouvert_le": obj.gap_decouvert_le,
                "valide_le": obj.valide_le, "valide_par": obj.valide_par}


async def _patch(entity, ids, item_id, payload):
    """Édition via le service générique, une transaction par appel (comme PUT /api/…)."""
    from app.api import service
    from app.api.registry import REGISTRY
    from app.db.session import rls_session

    async with rls_session(
        user_id=ids["user"], role="auditeur", client_scope=[ids["org"]]
    ) as s:
        obj = await service.get_entity(s, REGISTRY[entity], uuid.UUID(item_id))
        obj = await service.update_entity(
            s, REGISTRY[entity], obj, payload, actor_id=ids["user"]
        )
        await s.flush()
        return {"statut": obj.statut, "valide_le": obj.valide_le, "valide_par": obj.valide_par}


@pytest.mark.asyncio
async def test_tickets_enriched_joins_exercise_run_and_audit():
    """Le ticket rattaché à une étape remonte son exercice, son RUN, son audit et les
    applications de l'audit ; le ticket sans étape source reste listé, rattachement vide."""
    from sqlalchemy import text

    from app.api.routes.tickets import compute_tickets
    from app.db.session import rls_session, service_session

    org = str(uuid.uuid4())
    app_id, audit, exo, step = (str(uuid.uuid4()) for _ in range(4))
    t_lie, t_orphelin = str(uuid.uuid4()), str(uuid.uuid4())

    async with service_session("admin_service") as s:
        await s.execute(text(_INS_ORG), {"id": org, "nom": "Org tickets", "code": "TKOR"})
        await s.execute(text(_INS_APP), {"id": app_id, "org": org})
        await s.execute(text(_INS_AUDIT), {"id": audit, "org": org, "apps": [app_id]})
        await s.execute(text(_INS_EXO), {"id": exo, "audit": audit, "org": org, "run": 3})
        await s.execute(text(_INS_STEP), {"id": step, "exo": exo, "org": org})
        await s.execute(text(_INS_TICKET), {
            "id": t_lie, "org": org, "ref": "TICK_202606-01_TKOR_TKAPP_T1041", "seq": 1,
            "step": step, "d3f": '["D3-NTA"]', "titre": "Exfiltration inhabituelle",
            "regle": "title: exfil\nlevel: high\n",
        })
        # Ticket sans étape source : le LEFT JOIN ne doit pas l'évincer de la liste.
        await s.execute(text(_INS_TICKET), {
            "id": t_orphelin, "org": org, "ref": "TICK_202606-02_TKOR_TKAPP_T1041", "seq": 2,
            "step": None, "d3f": "[]", "titre": None, "regle": None,
        })
        await s.commit()

    try:
        async with rls_session(user_id=str(uuid.uuid4()), role="auditeur", client_scope=[org]) as s:
            by_id = {r["id"]: r for r in await compute_tickets(s)}
            assert set(by_id) == {t_lie, t_orphelin}

            lie = by_id[t_lie]
            assert lie["exercise_id"] == exo
            assert lie["run_number"] == 3
            assert lie["audit_id"] == audit
            assert lie["applications"] == [app_id]
            assert lie["step_titre"] == "Exfiltration C2"
            assert lie["step_verdict"] == "no_telemetry"
            assert lie["step_ordre"] == 4
            # Titre et contenu de règle sont deux colonnes distinctes (migration 0019).
            assert lie["regle_titre"] == "Exfiltration inhabituelle"
            assert lie["regle"].startswith("title: exfil")
            assert lie["mesure_d3fend"] == ["D3-NTA"]
            # Sérialisation JSON-compatible : uuid en str, horodatage en ISO.
            assert isinstance(lie["created_at"], str)

            orph = by_id[t_orphelin]
            assert orph["source_attack_step_id"] is None
            assert orph["exercise_id"] is None and orph["run_number"] is None
            assert orph["audit_id"] is None and orph["applications"] == []
            assert orph["regle_titre"] is None
    finally:
        await _cleanup([org])


@pytest.mark.asyncio
async def test_tickets_enriched_rls_isolation():
    """Le ticket d'un autre client n'apparaît pas : la route n'écrit aucun filtre client,
    tout repose sur la RLS — une régression y serait une fuite inter-clients."""
    from sqlalchemy import text

    from app.api.routes.tickets import compute_tickets
    from app.db.session import rls_session, service_session

    org_a, org_b = str(uuid.uuid4()), str(uuid.uuid4())
    t_a, t_b = str(uuid.uuid4()), str(uuid.uuid4())

    async with service_session("admin_service") as s:
        await s.execute(text(_INS_ORG), {"id": org_a, "nom": "Rls tickets A", "code": "TKRA"})
        await s.execute(text(_INS_ORG), {"id": org_b, "nom": "Rls tickets B", "code": "TKRB"})
        for tid, org, seq in ((t_a, org_a, 1), (t_b, org_b, 1)):
            await s.execute(text(_INS_TICKET), {
                "id": tid, "org": org, "ref": f"TICK_202606-{seq:02d}_X_Y_T1041", "seq": seq,
                "step": None, "d3f": "[]", "titre": None, "regle": None,
            })
        await s.commit()

    try:
        async with rls_session(user_id=str(uuid.uuid4()), role="auditeur", client_scope=[org_a]) as s:
            ids = {r["id"] for r in await compute_tickets(s)}
            assert t_a in ids
            assert t_b not in ids
    finally:
        await _cleanup([org_a, org_b])


# ── Chronologie : horodatages dérivés du statut et de l'étape source ──────────────


@pytest.mark.asyncio
async def test_ticket_close_stamps_validation_and_reopen_clears():
    """`statut = clos` date la validation et enregistre le validateur ; la réouverture
    l'efface. Une édition qui ne touche pas au statut ne décale pas la date."""
    ids = await _make_chain()
    try:
        created = await _create_ticket(ids, statut="ouvert")
        assert created["valide_le"] is None
        assert created["valide_par"] is None

        closed = await _patch("tickets", ids, created["id"], {"statut": "clos"})
        assert closed["valide_le"] is not None
        assert closed["valide_par"] == uuid.UUID(ids["user"])

        # Idempotence : ré-enregistrer un ticket déjà clos garde la date de PREMIÈRE
        # validation — sinon le délai de couverture repartirait de zéro à chaque édition.
        again = await _patch("tickets", ids, created["id"],
                             {"statut": "clos", "priorite": "P2"})
        assert again["valide_le"] == closed["valide_le"]

        # Une édition sans `statut` ne touche à rien non plus.
        untouched = await _patch("tickets", ids, created["id"], {"priorite": "P3"})
        assert untouched["valide_le"] == closed["valide_le"]

        reopened = await _patch("tickets", ids, created["id"], {"statut": "en_cours"})
        assert reopened["valide_le"] is None
        assert reopened["valide_par"] is None

        # Re-clore repose une date fraîche (et non l'ancienne).
        reclosed = await _patch("tickets", ids, created["id"], {"statut": "clos"})
        assert reclosed["valide_le"] is not None
        assert reclosed["valide_le"] >= closed["valide_le"]
    finally:
        await _cleanup([ids["org"]], [ids["user"]])


@pytest.mark.asyncio
async def test_ticket_creation_dates_gap_from_step():
    """`gap_decouvert_le` est posé à la création depuis l'horodatage de l'étape source :
    l'angle mort a été découvert au moment où l'étape a été jouée."""
    played = datetime(2026, 6, 12, 9, 30, tzinfo=UTC)
    ids = await _make_chain(step_ts=played)
    try:
        created = await _create_ticket(ids)
        assert created["gap_decouvert_le"] == played
    finally:
        await _cleanup([ids["org"]], [ids["user"]])


@pytest.mark.asyncio
async def test_ticket_gap_falls_back_to_exercise_date_then_respects_explicit_value():
    """Étape non horodatée → repli sur la date de l'exercice (minuit UTC). Et une valeur
    explicite prime toujours : le champ reste `writable`."""
    ids = await _make_chain(exo_date=date(2026, 6, 12))
    try:
        derived = await _create_ticket(ids)
        assert derived["gap_decouvert_le"] == datetime(2026, 6, 12, tzinfo=UTC)

        explicit = datetime(2026, 5, 2, 8, 0, tzinfo=UTC)
        forced = await _create_ticket(ids, gap_decouvert_le=explicit.isoformat())
        assert forced["gap_decouvert_le"] == explicit
    finally:
        await _cleanup([ids["org"]], [ids["user"]])


@pytest.mark.asyncio
async def test_vulnerability_corrigee_stamps_validation():
    """Même dérivé sur les vulnérabilités, dont le statut validant est `corrigee`."""
    from app.api import service
    from app.api.registry import REGISTRY
    from app.db.session import rls_session

    ids = await _make_chain()
    try:
        async with rls_session(
            user_id=ids["user"], role="auditeur", client_scope=[ids["org"]]
        ) as s:
            obj = await service.create_entity(
                s, REGISTRY["vulnerabilities"],
                {"client_id": ids["org"], "severite": "haute", "cvss_score": 8.1,
                 "statut": "ouverte"},
                actor_id=ids["user"],
            )
            await s.flush()
            vuln_id = str(obj.id)
            assert obj.valide_le is None

        fixed = await _patch("vulnerabilities", ids, vuln_id, {"statut": "corrigee"})
        assert fixed["valide_le"] is not None
        assert fixed["valide_par"] == uuid.UUID(ids["user"])

        # Un statut terminal qui n'est PAS une correction (risque accepté) ne vaut pas
        # validation : la remise en cause efface l'horodatage.
        accepted = await _patch("vulnerabilities", ids, vuln_id, {"statut": "acceptee"})
        assert accepted["valide_le"] is None
        assert accepted["valide_par"] is None
    finally:
        await _cleanup([ids["org"]], [ids["user"]])
