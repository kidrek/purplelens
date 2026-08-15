import { ref } from 'vue'
import { api } from '../api/client'

// Contre-mesures D3FEND dérivées d'un ensemble de techniques ATT&CK, et surtout la
// correspondance INVERSE : pour chaque mesure, les techniques qui l'ont fait remonter.
// C'est ce que les tiroirs affichent en sous-ligne — « File analysis » ne dit rien tant
// qu'on ne sait pas de quelle technique testée elle découle.
//
// Le calcul est celui du serveur (reference/attack_d3fend.py), exposé par
// /api/reference/d3fend/suggest : on ne réimplémente pas la table de correspondance
// côté client, elle est volontairement partielle et amenée à s'enrichir.
//
// État par instance (et non cache global comme useRefNames) : chaque tiroir interroge sa
// propre liste de techniques, il n'y a rien à mutualiser entre eux.
export function useD3fendSources() {
  const suggestions = ref([])   // mesures dédupliquées, dans l'ordre rendu par le serveur
  const sources = ref({})       // { 'D3-FA': ['T1005', 'T1105', …] }

  async function load(techniques) {
    const list = (Array.isArray(techniques) ? techniques : []).filter(Boolean)
    if (!list.length) { suggestions.value = []; sources.value = {}; return }
    const q = encodeURIComponent(list.join(','))
    // Échec réseau -> listes vides : l'appelant masque son panneau, il ne casse pas le
    // tiroir (même dégradation gracieuse que les safeList d'AuditDrawer).
    const d = await api.get(`/reference/d3fend/suggest?techniques=${q}`).catch(() => null)
    if (!d) { suggestions.value = []; sources.value = {}; return }
    // by_technique = { technique: [mesures] } -> inversé en { mesure: [techniques] },
    // en gardant l'ordre d'arrivée des techniques (celui de la liste fournie).
    const inv = {}
    for (const [tech, measures] of Object.entries(d.by_technique || {})) {
      for (const m of measures || []) (inv[m] ||= []).push(tech)
    }
    suggestions.value = d.suggestions || []
    sources.value = inv
  }

  return { suggestions, sources, load }
}
