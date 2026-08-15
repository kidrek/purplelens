"""Ticket de détection : titre de règle + renommage `regle_sigma` → `regle`.

Le champ portait un nom qui présupposait le langage : toutes les règles de détection ne
sont pas des Sigma — ce peut être une KQL, une SPL, une EQL ou une requête maison. Le
contenu devient `regle`, et un `regle_titre` distinct porte l'intitulé court affiché en
tête de liste (le contenu, multiligne, n'est pas affichable en cellule de tableau).

Idempotente : la 0001 crée le schéma depuis les modèles courants, donc sur une base
neuve `detection_ticket` naît déjà avec `regle` et `regle_titre` (sans `regle_sigma`).

Revision ID: 0019_ticket_regle_titre
Revises: 0018_organisation_code_unique
"""
from __future__ import annotations

from alembic import op

revision = "0019_ticket_regle_titre"
down_revision = "0018_organisation_code_unique"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE detection_ticket ADD COLUMN IF NOT EXISTS regle_titre text")
    op.execute(
        """
        DO $$
        BEGIN
          IF EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_name = 'detection_ticket' AND column_name = 'regle_sigma'
          ) THEN
            ALTER TABLE detection_ticket RENAME COLUMN regle_sigma TO regle;
          END IF;
        END
        $$
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
          IF EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_name = 'detection_ticket' AND column_name = 'regle'
          ) THEN
            ALTER TABLE detection_ticket RENAME COLUMN regle TO regle_sigma;
          END IF;
        END
        $$
        """
    )
    op.execute("ALTER TABLE detection_ticket DROP COLUMN IF EXISTS regle_titre")
