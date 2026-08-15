"""Bibliothèque : `corpus_article.ordre` — position d'un article dans son domaine.

Le domaine d'un article est son profil principal (`profils[0]` : aud/voc/cti/mgr).
`ordre` est la position de l'article au sein de ce domaine (1..N), utilisée côté
frontend pour construire un mini-identifiant de référence (ex. `AUD-1`, `CTI-3`) et
pour ordonner les articles d'un même domaine selon une séquence de lecture voulue.
Ni l'UUID `id` (sans signification chronologique) ni le tri alphabétique par défaut
(`slug`) ne peuvent porter cette information ; elle est donc explicite, chargée
depuis `corpus.json` (source de vérité versionnée du corpus) par le seed.

Revision ID: 0021_corpus_article_ordre
Revises: 0020_vulnerability_audit_action
"""
from __future__ import annotations

from alembic import op

revision = "0021_corpus_article_ordre"
down_revision = "0020_vulnerability_audit_action"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE corpus_article "
        "ADD COLUMN IF NOT EXISTS ordre integer NOT NULL DEFAULT 1"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE corpus_article DROP COLUMN IF EXISTS ordre")
