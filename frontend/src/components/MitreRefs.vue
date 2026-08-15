<script setup>
import { computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRefNames } from '../composables/useRefNames'
import { attackUrl, d3fendUrl } from '../utils/mitreLinks'
import { D3FEND_CATEGORY_TONE, TTP_ORIGIN_ORDER, TTP_ORIGIN_TONE } from '../tones'

// Rendu unique des références MITRE (D3FEND, ATT&CK) partout où un tiroir en liste.
// Auparavant chaque tiroir avait le sien : puce cyan au code brut (Ticket, Exercice),
// puce verte (Vulnérabilité), rangée à pastille de catégorie (Scénario). C'est cette
// dernière qui fait référence — le code seul ne dit rien, le nom résolu si.
//
// Deux gabarits :
//   rows   (défaut) — rangées pleine largeur : catégorie, nom, code. Pour une section.
//   inline          — puce compacte, code + nom en infobulle. Pour une cellule ou une
//                     ligne déjà dense (grille d'identité, timeline d'étapes).
const props = defineProps({
  catalog: { type: String, required: true },        // 'd3fend' | 'attack'
  ids: { type: [Array, String], default: () => [] },
  variant: { type: String, default: 'rows' },       // 'rows' | 'inline'
  note: { type: String, default: '' },              // note de bas de bloc (gabarit rows)
  // Techniques ATT&CK dont chaque mesure découle : { 'D3-FA': ['T1005', …] }. Rendues en
  // sous-ligne, SANS écrêtage — une mesure peut remonter de 6 techniques et c'est
  // précisément là que se lisent les recoupements.
  sources: { type: Object, default: () => ({}) },
  // Origines de chaque technique : { 'T1078': ['action', 'vulnerabilite'] }. Cumulées :
  // une technique à la fois jouée et prévue au scénario porte deux pastilles. Omis quand
  // toutes les techniques ont la même origine (tiroirs Scénario, Vulnérabilité) — la
  // couleur ne porterait alors aucune information.
  origins: { type: Object, default: () => ({}) },
  legend: { type: Boolean, default: false },        // légende des origines, au-dessus de la liste
})

const { t } = useI18n()
const { preload, refName, refMeta } = useRefNames()

onMounted(() => { preload([props.catalog]) })

// Un champ de référentiel est tantôt un tableau (mesure_d3fend, techniques), tantôt une
// valeur seule (technique_attack) : on normalise ici plutôt que chez chaque appelant.
const list = computed(() => {
  const v = props.ids
  return (Array.isArray(v) ? v : (v ? [v] : [])).filter(Boolean)
})

// D3FEND : catégorie de la mesure (Harden/Detect/…), repli sur Detect quand le
// référentiel n'est pas encore chargé ou ne la porte pas. ATT&CK : tactique, absente de
// beaucoup d'entrées — on n'affiche alors aucune pastille plutôt qu'un repli trompeur.
function tagOf(id) {
  const meta = refMeta(props.catalog, id)
  if (props.catalog === 'd3fend') return meta?.category || 'Detect'
  return meta?.tactic || ''
}
function toneOf(id) {
  if (props.catalog !== 'd3fend') return 'violet'
  return D3FEND_CATEGORY_TONE[tagOf(id)] || 'violet'
}
function nameOf(id) {
  return refName(props.catalog, id) || id
}
// D3FEND s'adresse par un slug dérivé du nom, ATT&CK par son ext_id (cf. utils/mitreLinks).
function urlOf(id) {
  return props.catalog === 'd3fend' ? d3fendUrl(refName('d3fend', id)) : attackUrl(id)
}
const linkTitle = computed(() =>
  t(props.catalog === 'd3fend' ? 'mitre.open_d3fend' : 'mitre.open_attack'))

// Techniques sources d'une mesure, dans l'ordre où le serveur les a rendues.
function sourcesOf(id) {
  return props.sources?.[id] || []
}
// Origines d'une technique, réordonnées selon TTP_ORIGIN_ORDER pour que les pastilles se
// lisent toujours dans le même sens d'une puce à l'autre.
function originsOf(tech) {
  const set = props.origins?.[tech] || []
  return TTP_ORIGIN_ORDER.filter((o) => set.includes(o))
}
const originTone = (o) => TTP_ORIGIN_TONE[o] || 'gray'
// La couleur ne doit jamais être seule porteuse du sens : chaque puce énonce ses origines.
function ttpTitle(tech) {
  const origins = originsOf(tech).map((o) => t(`mitre.origin.${o}`))
  return origins.length ? `${tech} — ${origins.join(', ')}` : tech
}
</script>

<template>
  <!-- Chaîne v-if/v-else-if : une seule racine rendue, l'appelant peut donc poser une
       classe d'espacement sur le composant. -->
  <div v-if="list.length && variant === 'rows'">
    <!-- Légende rendue ici et non chez l'appelant : le composant détient le vocabulaire
         des origines ET leurs couleurs, les deux ne peuvent donc pas se désynchroniser. -->
    <div v-if="legend" class="ref-legend">
      <span class="rl-lbl">{{ t('mitre.origin_label') }}</span>
      <span v-for="o in TTP_ORIGIN_ORDER" :key="o" class="rl-item">
        <i :class="['ttp-dot', 'td-' + originTone(o)]"></i>{{ t(`mitre.origin.${o}`) }}
      </span>
    </div>

    <!-- Rangées : la pastille de catégorie porte la couleur, le nom porte le sens, le
         code reste lisible caractère par caractère (chasse fixe). -->
    <div class="ref-list">
      <a v-for="id in list" :key="id" class="ref-row"
         :href="urlOf(id)" target="_blank" rel="noopener noreferrer" :title="linkTitle">
        <span v-if="tagOf(id)" :class="['pill', 'pill-' + toneOf(id)]">{{ tagOf(id) }}</span>
        <span class="ref-main">
          <span class="ref-name">{{ nameOf(id) }}</span>
          <!-- Sous-ligne : d'où vient la mesure. Les puces ne sont pas des liens — la
               rangée en est déjà un, et un <a> imbriqué est invalide. -->
          <span v-if="sourcesOf(id).length" class="ref-src">
            <span v-for="tech in sourcesOf(id)" :key="tech" class="ttp" :title="ttpTitle(tech)">
              {{ tech }}
              <span v-if="originsOf(tech).length" class="ttp-dots">
                <i v-for="o in originsOf(tech)" :key="o" :class="['ttp-dot', 'td-' + originTone(o)]"></i>
              </span>
            </span>
          </span>
        </span>
        <span class="ref-id">{{ id }} ↗</span>
      </a>
    </div>
    <p v-if="note" class="ref-note">{{ note }}</p>
  </div>

  <!-- Compact : le nom passe en infobulle, la place manque pour l'afficher. -->
  <span v-else-if="list.length" class="ref-inline">
    <a v-for="id in list" :key="id" :class="['ref-chip', 'rc-' + toneOf(id)]"
       :href="urlOf(id)" target="_blank" rel="noopener noreferrer"
       :title="nameOf(id) + ' — ' + linkTitle">{{ id }}</a>
  </span>
</template>

<style scoped>
/* Gabarit repris VERBATIM des rangées .d3-row du tiroir Scénario, d'où il est retiré. */
.ref-list{display:flex;flex-direction:column;gap:1px;border:1px solid var(--border);border-radius:var(--r-mini);overflow:hidden}
/* flex-start, et non center : la rangée passe sur deux lignes dès qu'elle porte une
   sous-ligne de techniques. Le décalage d'1px réaligne optiquement la pastille et le code
   sur le nom, dont la taille de police est la plus grande des trois. */
.ref-row{display:flex;align-items:flex-start;gap:12px;padding:10px 12px;background:var(--surface-3);
  text-decoration:none;border-bottom:1px solid var(--border-2)}
.ref-row:last-child{border-bottom:none}
.ref-row:hover{border-color:var(--c-violet-bd)}
.ref-row > .pill{flex:0 0 auto;margin-top:1px}
.ref-main{flex:1;min-width:0}
.ref-name{display:block;font-size:13px;color:var(--text)}
.ref-id{font-family:var(--font-data);font-size:11.5px;font-weight:600;color:var(--c-violet-tx);
  white-space:nowrap;flex:0 0 auto;margin-top:1px}
.ref-note{font-size:11px;color:var(--faint);margin:10px 0 0}

/* Sous-ligne « d'où vient cette mesure » — ton atténué délibéré : c'est un rappel de
   provenance, il ne doit pas concurrencer le nom de la mesure. */
.ref-src{display:flex;flex-wrap:wrap;gap:5px;margin-top:6px}
.ttp{display:inline-flex;align-items:center;gap:5px;padding:3px 7px;border-radius:var(--r-mini);
  background:var(--field);border:1px solid var(--border-field);
  font-family:var(--font-data);font-size:10.5px;color:var(--muted);white-space:nowrap}
.ttp-dots{display:inline-flex;gap:3px}
/* 6px : en dessous, les pastilles deviennent indistinctes en thème clair. */
.ttp-dot{width:6px;height:6px;border-radius:50%;display:inline-block;flex:0 0 auto}
.td-violet{background:var(--violet)}
.td-cyan{background:var(--cyan)}
.td-amber{background:var(--amber)}
.td-gray{background:var(--faint)}

.ref-legend{display:flex;flex-wrap:wrap;align-items:center;gap:14px;margin-bottom:8px}
.rl-lbl{font-family:var(--font-eyebrow);text-transform:uppercase;letter-spacing:.05em;
  font-size:10px;color:var(--faint);font-weight:var(--eyebrow-weight)}
.rl-item{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;color:var(--muted)}

/* Puce compacte — géométrie du .chip normatif (base.css §0.3). */
.ref-inline{display:inline-flex;flex-wrap:wrap;gap:6px;vertical-align:middle}
.ref-chip{display:inline-flex;align-items:center;height:22px;padding:0 9px;line-height:1;white-space:nowrap;
  border-radius:var(--r-pill);border:1px solid var(--border-2);background:var(--surface-3);
  font-family:var(--font-data);font-size:11px;font-weight:500;color:var(--muted);text-decoration:none}
.rc-violet{background:var(--c-violet-bg);border-color:var(--c-violet-bd);color:var(--c-violet-tx)}
.rc-green{background:var(--c-green-bg);border-color:var(--c-green-bd);color:var(--c-green-tx)}
.rc-amber{background:var(--c-amber-bg);border-color:var(--c-amber-bd);color:var(--c-amber-tx)}
.rc-blue{background:var(--c-blue-bg);border-color:var(--c-blue-bd);color:var(--c-blue-tx)}
.rc-red{background:var(--c-red-bg);border-color:var(--c-red-bd);color:var(--c-red-tx)}
.rc-cyan{background:var(--c-cyan-bg);border-color:var(--c-cyan-bd);color:var(--c-cyan-tx)}
</style>
