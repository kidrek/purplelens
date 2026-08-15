import { computed } from 'vue'
import { useUiStore } from '../stores/ui'

// Périmètre client global (sélecteur de la barre du haut) — source UNIQUE pour toutes
// les vues, tableaux et blocs KPI. Un périmètre vide signifie « tous les clients
// accessibles » : on n'envoie alors aucun paramètre et le serveur applique son seul
// cloisonnement (RLS + can()). Le périmètre ne fait jamais qu'élaguer ce que le serveur
// autorise déjà — il n'ouvre aucun accès.
export function useClientScope() {
  const ui = useUiStore()

  const ids = computed(() => ui.activeClients)
  const active = computed(() => ids.value.length > 0)

  // Options { id, label } du périmètre, format partagé avec RefacSelect. Quand un
  // périmètre est actif, les filtres « Organisation » des pages ne proposent plus que
  // ces clients-là (le cumul étant une intersection, le reste ne ramènerait rien).
  const options = computed(() => {
    const list = active.value
      ? ui.clients.filter((c) => ids.value.includes(c.id))
      : ui.clients
    return list.map((c) => ({ id: c.id, label: `${c.code || ''} ${c.nom}`.trim() }))
  })

  // Ajoute le périmètre à un URLSearchParams sous forme de valeurs répétées
  // (`client_id=a&client_id=b`). `name` varie selon l'entité : `organisation_id` pour
  // les ressources, `id` pour les organisations elles-mêmes.
  function appendTo(params, name = 'client_id') {
    for (const id of ids.value) params.append(name, id)
    return params
  }

  // Suffixe de requête prêt à concaténer (`''` si aucun périmètre actif).
  function queryString(name = 'client_id') {
    const qs = appendTo(new URLSearchParams(), name).toString()
    return qs ? `?${qs}` : ''
  }

  // Prédicat de filtrage côté client, pour les listes déjà chargées en mémoire.
  function matches(row, field = 'client_id') {
    return !active.value || ids.value.includes(row?.[field])
  }

  // Cumul périmètre global × filtre de page : intersection. Un filtre de page vide
  // hérite du périmètre ; un périmètre vide laisse le filtre de page seul maître.
  function narrow(localIds = []) {
    if (!active.value) return localIds
    if (!localIds.length) return ids.value
    return localIds.filter((v) => ids.value.includes(v))
  }

  return { ids, active, options, appendTo, queryString, matches, narrow }
}
