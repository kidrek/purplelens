// Navigation groupée, partagée entre le menu latéral et la palette ⌘K.
// Reproduit les groupes de la maquette : Pilotage / Connaissance / Livrables / Système.
// `count` = nom d'entité pour le badge de dénombrement (via /{entity}?limit=1 → total).
// `countClientField` = colonne de périmètre client de cette entité, quand elle diffère
//            du `client_id` par défaut — sans quoi le badge ignorerait le périmètre actif
//            et n'aurait plus le même total que la page.
// `adminOnly` masque l'entrée hors rôle admin.
// `entity` = entité dont la lecture est requise pour voir le lien (masquage piloté
//            serveur via les `readable_entities` de /whoami — la matrice reste l'autorité).
export const NAV_GROUPS = [
  {
    id: 'pilotage',
    items: [
      { id: 'cockpit', icon: 'gauge', to: '/' },
      { id: 'exercices', icon: 'loop', to: '/exercices', count: 'exercices' },
      { id: 'audits', icon: 'clipboard', to: '/audits', count: 'audits' },
      { id: 'vulnerabilities', icon: 'bug', to: '/vulnerabilities', count: 'vulnerabilities' },
      { id: 'tickets', icon: 'ticket', to: '/tickets', count: 'tickets' },
    ],
  },
  {
    id: 'connaissance',
    items: [
      { id: 'attack-matrix', icon: 'grid', to: '/attack-matrix' },
      { id: 'scenarios', icon: 'target', to: '/scenarios', count: 'scenarios' },
      { id: 'applications', icon: 'app', to: '/applications', count: 'applications' },
      { id: 'organisations', icon: 'building', to: '/organisations', count: 'organisations', countClientField: 'id' },
      { id: 'ressources', icon: 'users', to: '/ressources', count: 'ressources', countClientField: 'organisation_id' },
    ],
  },
  {
    id: 'livrables',
    items: [
      { id: 'deliverables', icon: 'doc', to: '/deliverables', count: 'deliverables' },
      { id: 'journal', icon: 'shield', to: '/journal', entity: 'journal' },
      { id: 'evidence', icon: 'folder', to: '/evidence' },
    ],
  },
  {
    id: 'systeme',
    items: [
      { id: 'bibliotheque', icon: 'book', to: '/bibliotheque', count: 'corpus' },
      { id: 'parametres', icon: 'gear', to: '/parametres' },
      { id: 'admin', icon: 'users', to: '/admin', adminOnly: true },
    ],
  },
]

// Liste à plat (pour la palette de commandes).
export const NAV_FLAT = NAV_GROUPS.flatMap((g) => g.items)
