import { defineStore } from 'pinia'
import { api } from '../api/client'

// Clé de persistance du périmètre client. Ce n'est qu'un confort d'affichage : le
// serveur reste seul juge de ce que l'utilisateur peut voir (RLS + can()). Restaurer
// un id périmé n'ouvre donc aucun accès — au pire il ne ramène rien, et loadClients()
// l'élague de toute façon.
const SCOPE_KEY = 'pc.activeClients'

function readScope() {
  try {
    const raw = JSON.parse(localStorage.getItem(SCOPE_KEY) || '[]')
    return Array.isArray(raw) ? raw.filter((v) => typeof v === 'string') : []
  } catch { return [] }
}

function writeScope(ids) {
  try { localStorage.setItem(SCOPE_KEY, JSON.stringify(ids)) } catch { /* mode privé */ }
}

// Préférences d'affichage. Le thème (A clair / B SOC sombre) est piloté par
// body[data-theme="light"|"dark"] conformément à la DA.
export const useUiStore = defineStore('ui', {
  state: () => ({
    theme: 'dark',
    // Périmètre client actif : liste d'ids d'organisations clientes. Vide = tous les
    // clients accessibles. Consommé partout via le composable `useClientScope`.
    activeClients: readScope(),
    clients: [], // organisations client accessibles
    toast: null,
    articleSlug: null, // article corpus ouvert en drawer global (⌘K), sans navigation
  }),
  actions: {
    setTheme(t) {
      const norm = t === 'A' ? 'light' : t === 'B' ? 'dark' : t
      this.theme = norm
      document.body.setAttribute('data-theme', norm)
    },
    toggleTheme() {
      this.setTheme(this.theme === 'dark' ? 'light' : 'dark')
    },
    setClients(list) { this.clients = list },
    // (Re)charge la liste des organisations clientes accessibles (sélecteur de périmètre
    // + autocomplétions). Appelé au démarrage et après création d'une organisation, pour
    // que la nouvelle org apparaisse immédiatement sans recharger la page. Silencieux.
    // `limit=500` : la valeur par défaut de l'API (50) tronquait le sélecteur.
    async loadClients() {
      try {
        const d = await api.list('organisations', '?limit=500')
        const orgs = Array.isArray(d) ? d : (d?.items ?? [])
        this.clients = orgs
          .filter((o) => o.role === 'client')
          .map((o) => ({ id: o.id, nom: o.nom, code: o.code }))
        // Élagage : le périmètre autorisé a pu se réduire entre deux sessions (rôle
        // changé, organisation supprimée). On ne garde que ce qui est encore listé.
        this.setActiveClients(this.activeClients.filter(
          (id) => this.clients.some((c) => c.id === id),
        ))
      } catch { /* non bloquant */ }
    },
    openArticle(slug) { this.articleSlug = slug },
    closeArticle() { this.articleSlug = null },
    setActiveClients(ids) {
      this.activeClients = [...new Set(ids)]
      writeScope(this.activeClients)
    },
    clearActiveClients() { this.setActiveClients([]) },
    notify(message, kind = 'info') {
      this.toast = { message, kind, at: Date.now() }
    },
  },
})
