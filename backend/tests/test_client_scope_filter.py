"""Périmètre client multi-valeurs — filtre de liste et agrégats (gated, données réelles).

Le sélecteur de périmètre du header envoie N valeurs répétées (`?client_id=a&client_id=b`).
On vérifie ici que :
  - la liste générique en fait une UNION (et non une seule valeur retenue) ;
  - le filtre s'applique aussi aux entités dont la colonne de périmètre n'est pas
    `client_id` (`ressources` → `organisation_id`, `organisations` → `id`) ;
  - une colonne hors liste blanche `filterable` est ignorée (pas d'injection de critère) ;
  - le filtre RESTREINT à l'intérieur de la RLS, il ne l'élargit jamais.
"""
from __future__ import annotations

import os
import uuid

import pytest

pytest.importorskip("asyncpg")
pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL requis")

_INS_ORG = (
    "INSERT INTO organisation (id,nom,code,role,tlp_defaut,statut,created_at,updated_at) "
    "VALUES (:id,:nom,:code,'client','AMBER','actif',now(),now())"
)
_INS_APP = (
    "INSERT INTO application (id,client_id,nom,code,criticite,created_at,updated_at) "
    "VALUES (gen_random_uuid(),:client,:nom,:code,'moyenne',now(),now())"
)
_INS_RES = (
    "INSERT INTO ressource (id,organisation_id,nom,type,role,created_at,updated_at) "
    "VALUES (gen_random_uuid(),:org,:nom,'humaine','soc',now(),now())"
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


async def _seed(s, orgs):
    """Sème une organisation + une application + une ressource par id fourni.

    Ne COMMITE PAS : `SET LOCAL` étant transactionnel, un commit efface le contexte RLS
    de la session et toute lecture ultérieure retomberait fail-closed (0 ligne). Les
    appelants qui ont besoin de données visibles depuis une AUTRE session committent
    juste avant de sortir du bloc.
    """
    from sqlalchemy import text

    for i, oid in enumerate(orgs):
        await s.execute(text(_INS_ORG), {"id": oid, "nom": f"Scope {i}", "code": f"SCOPE{i}"})
        await s.execute(text(_INS_APP), {"client": oid, "nom": f"App {i}", "code": f"APP{i}"})
        await s.execute(text(_INS_RES), {"org": oid, "nom": f"Res {i}"})


async def _cleanup(orgs):
    from sqlalchemy import text

    from app.db.session import service_session

    async with service_session("admin_service") as s:
        for table, col in (("ressource", "organisation_id"), ("application", "client_id")):
            await s.execute(
                text(f"DELETE FROM {table} WHERE {col} = ANY(CAST(:ids AS uuid[]))"), {"ids": orgs}
            )
        await s.execute(
            text("DELETE FROM organisation WHERE id = ANY(CAST(:ids AS uuid[]))"), {"ids": orgs}
        )
        await s.commit()


async def _list(session, entity, filters):
    from app.api.registry import spec_for
    from app.api.service import list_entities

    rows, total = await list_entities(
        session, spec_for(entity), limit=500, offset=0, filters=filters
    )
    return rows, total


@pytest.mark.asyncio
async def test_multi_value_filter_is_a_union():
    """Deux clients sélectionnés → union des lignes, et non l'un des deux seulement."""
    from app.db.session import service_session

    a, b, c = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    try:
        async with service_session("admin_service") as s:
            await _seed(s, [a, b, c])

            rows, _ = await _list(s, "applications", {"client_id": [a, b]})
            got = {str(r.client_id) for r in rows}
            assert got == {a, b}, "l'union des deux clients doit être retournée"

            rows_one, _ = await _list(s, "applications", {"client_id": [a]})
            assert {str(r.client_id) for r in rows_one} == {a}

            # Le périmètre du header porte sur `organisation_id` pour les ressources et
            # sur `id` pour les organisations elles-mêmes : sans ces entrées, ces deux
            # pages ignoraient purement et simplement le sélecteur.
            rows_res, _ = await _list(s, "ressources", {"organisation_id": [a, c]})
            assert {str(r.organisation_id) for r in rows_res} == {a, c}

            rows_org, _ = await _list(s, "organisations", {"id": [b]})
            assert {str(r.id) for r in rows_org} == {b}
    finally:
        await _cleanup([a, b, c])


@pytest.mark.asyncio
async def test_non_filterable_column_is_ignored():
    """Une colonne hors liste blanche ne filtre rien (jamais d'injection de critère)."""
    from app.db.session import service_session

    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    try:
        async with service_session("admin_service") as s:
            await _seed(s, [a, b])
            ref, _ = await _list(s, "applications", {"client_id": [a, b]})
            same, _ = await _list(s, "applications", {"client_id": [a, b], "nom": ["App 0"]})
            assert len(same) == len(ref)
    finally:
        await _cleanup([a, b])


@pytest.mark.asyncio
async def test_filter_narrows_but_never_widens_rls_scope():
    """Demander un client hors périmètre RLS ne ramène rien — le filtre n'ouvre aucun accès."""
    from app.db.session import rls_session, service_session

    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    try:
        async with service_session("admin_service") as s:
            await _seed(s, [a, b])
            await s.commit()  # lecture depuis une autre session ci-dessous

        # Rôle cloisonné sur A qui demanderait A + B : seul A remonte.
        async with rls_session(user_id=str(uuid.uuid4()), role="auditeur", client_scope=[a]) as s:
            rows, _ = await _list(s, "applications", {"client_id": [a, b]})
            assert {str(r.client_id) for r in rows} == {a}

            # Et demander UNIQUEMENT le client hors périmètre ne ramène rien.
            rows_b, total_b = await _list(s, "applications", {"client_id": [b]})
            assert rows_b == [] and total_b == 0
    finally:
        await _cleanup([a, b])
