"""Lien « découverte par l'action » — cardinalité et cloisonnement (migration 0020).

Une action offensive découvre **plusieurs** vulnérabilités ; une vulnérabilité est découverte
par **une seule** action. La clé étrangère est donc portée par la vulnérabilité
(`vulnerability.audit_action_id`), l'ancienne `audit_action.vulnerabilite_id` — unique, donc
incapable d'exprimer cette cardinalité — ayant été supprimée.

Deux familles, comme test_audit_links.py :
  - gardes déclaratives (sans base) : le champ est en liste blanche du bon côté, et
    l'ancien n'y est plus ;
  - règles d'intégrité (base migrée requise, TEST_DATABASE_URL) : l'action liée appartient à
    l'audit de la vulnérabilité, et deux vulnérabilités peuvent partager une même action.
"""
from __future__ import annotations

import os
import uuid

import pytest

from app.api.registry import spec_for
from app.models.business import AuditAction, Vulnerability


# ── Gardes déclaratives ─────────────────────────────────────────────────────
def test_link_is_writable_on_the_vulnerability_side():
    assert "audit_action_id" in spec_for("vulnerabilities").writable


def test_old_link_is_gone_from_the_action_side():
    """Deux chemins d'écriture concurrents pour le même lien avaient produit un KPI muet."""
    assert "vulnerabilite_id" not in spec_for("audit_actions").writable
    assert "vulnerabilite_id" not in AuditAction.__table__.columns


def test_model_carries_the_column_on_the_vulnerability():
    col = Vulnerability.__table__.columns["audit_action_id"]
    assert col.nullable  # toutes les vulnérabilités ne sortent pas d'une action de test


# ── Règles d'intégrité (base réelle) ────────────────────────────────────────
_URL = os.environ.get("TEST_DATABASE_URL")


async def _service_ctx(session):
    """Contexte RLS de service : sans app.role posé, la RLS refuse tout INSERT."""
    from sqlalchemy import text

    await session.execute(text("SELECT set_config('app.role', 'admin_service', true)"))
    await session.execute(text("SELECT set_config('app.user_id', '', true)"))
    await session.execute(text("SELECT set_config('app.client_scope', '', true)"))


def _engine():
    from sqlalchemy.ext.asyncio import create_async_engine

    return create_async_engine(_URL.replace("postgresql://", "postgresql+asyncpg://"))


@pytest.mark.skipif(not _URL, reason="TEST_DATABASE_URL non défini")
@pytest.mark.anyio
async def test_action_must_belong_to_the_vulnerability_audit():
    """Une action d'un autre audit est refusée en 422 (jamais un 500 de contrainte).

    La clé étrangère ne suffit pas : PostgreSQL évalue les contraintes FK **hors RLS**, une
    requête forgée rattacherait donc une vulnérabilité à l'action d'un autre client sans que
    la base s'y oppose.
    """
    from fastapi import HTTPException
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.api import service
    from app.models.business import Audit, Organisation

    engine = _engine()
    async with AsyncSession(engine) as session:
        await _service_ctx(session)
        org = Organisation(nom="OrgLien", code="olien", role="client")
        session.add(org)
        await session.flush()
        aud_a = Audit(client_id=org.id, nom="AUD-A", categorie="pentest")
        aud_b = Audit(client_id=org.id, nom="AUD-B", categorie="pentest")
        session.add_all([aud_a, aud_b])
        await session.flush()
        act_b = AuditAction(audit_id=aud_b.id, client_id=org.id, titre="Action de B")
        session.add(act_b)
        await session.flush()

        # Action de l'audit B sur une vulnérabilité de l'audit A → refus.
        with pytest.raises(HTTPException) as exc:
            await service._validate_vuln_audit_link(
                session,
                {"audit_id": str(aud_a.id), "audit_action_id": str(act_b.id)},
                client_id=org.id,
            )
        assert exc.value.status_code == 422
        assert exc.value.detail == "audit_action_not_in_vulnerability_audit"

        # Action inexistante → refus distinct.
        with pytest.raises(HTTPException) as exc:
            await service._validate_vuln_audit_link(
                session,
                {"audit_id": str(aud_a.id), "audit_action_id": str(uuid.uuid4())},
                client_id=org.id,
            )
        assert exc.value.detail == "unknown_audit_action"

        # Même audit → accepté (aucune exception).
        act_a = AuditAction(audit_id=aud_a.id, client_id=org.id, titre="Action de A")
        session.add(act_a)
        await session.flush()
        await service._validate_vuln_audit_link(
            session,
            {"audit_id": str(aud_a.id), "audit_action_id": str(act_a.id)},
            client_id=org.id,
        )
        await session.rollback()
    await engine.dispose()


@pytest.mark.skipif(not _URL, reason="TEST_DATABASE_URL non défini")
@pytest.mark.anyio
async def test_partial_update_uses_the_existing_audit():
    """Édition qui ne renvoie pas `audit_id` : le contrôle s'appuie sur l'audit courant.

    Sans `current_audit_id`, une mise à jour partielle échapperait à la validation — et une
    vulnérabilité hors audit ne peut pas désigner d'action du tout.
    """
    from fastapi import HTTPException
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.api import service
    from app.models.business import Audit, Organisation

    engine = _engine()
    async with AsyncSession(engine) as session:
        await _service_ctx(session)
        org = Organisation(nom="OrgPartiel", code="opart", role="client")
        session.add(org)
        await session.flush()
        aud_a = Audit(client_id=org.id, nom="AUD-P-A", categorie="pentest")
        aud_b = Audit(client_id=org.id, nom="AUD-P-B", categorie="pentest")
        session.add_all([aud_a, aud_b])
        await session.flush()
        act_b = AuditAction(audit_id=aud_b.id, client_id=org.id, titre="Action de B")
        session.add(act_b)
        await session.flush()

        # `audit_id` absent du payload : l'audit courant (A) fait autorité → refus.
        with pytest.raises(HTTPException) as exc:
            await service._validate_vuln_audit_link(
                session, {"audit_action_id": str(act_b.id)},
                client_id=org.id, current_audit_id=aud_a.id,
            )
        assert exc.value.detail == "audit_action_not_in_vulnerability_audit"

        # Aucun audit, ni au payload ni sur l'enregistrement → message explicite.
        with pytest.raises(HTTPException) as exc:
            await service._validate_vuln_audit_link(
                session, {"audit_action_id": str(act_b.id)}, client_id=org.id,
            )
        assert exc.value.detail == "audit_action_requires_audit"

        # Lien explicitement vidé : rien à valider.
        await service._validate_vuln_audit_link(
            session, {"audit_action_id": None}, client_id=org.id, current_audit_id=aud_a.id,
        )
        await session.rollback()
    await engine.dispose()


@pytest.mark.skipif(not _URL, reason="TEST_DATABASE_URL non défini")
@pytest.mark.anyio
async def test_one_action_can_discover_several_vulnerabilities():
    """LA raison de la migration 0020 : l'ancienne FK unique sur l'action l'interdisait."""
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.models.business import Audit, Organisation

    engine = _engine()
    async with AsyncSession(engine) as session:
        await _service_ctx(session)
        org = Organisation(nom="OrgCard", code="ocard", role="client")
        session.add(org)
        await session.flush()
        aud = Audit(client_id=org.id, nom="AUD-CARD", categorie="pentest")
        session.add(aud)
        await session.flush()
        act = AuditAction(audit_id=aud.id, client_id=org.id,
                          titre="Injection SQL sur le formulaire de connexion")
        session.add(act)
        await session.flush()

        # Une même action démontre l'injection ET le contournement de contrôle d'accès.
        session.add_all([
            Vulnerability(client_id=org.id, audit_id=aud.id, audit_action_id=act.id,
                          titre="VULN-CARD-1", cwe="CWE-89"),
            Vulnerability(client_id=org.id, audit_id=aud.id, audit_action_id=act.id,
                          titre="VULN-CARD-2", cwe="CWE-284"),
        ])
        await session.flush()

        found = (await session.execute(
            select(Vulnerability.titre).where(Vulnerability.audit_action_id == act.id)
        )).scalars().all()
        assert sorted(found) == ["VULN-CARD-1", "VULN-CARD-2"]
        await session.rollback()
    await engine.dispose()
