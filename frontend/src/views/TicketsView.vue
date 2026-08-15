<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import EntityTable from '../components/EntityTable.vue'
import EntityForm from '../components/EntityForm.vue'
import DetailDrawer from '../components/DetailDrawer.vue'
import RefacSelect from '../components/RefacSelect.vue'
import RefPicker from '../components/RefPicker.vue'
import TicketDrawer from '../components/TicketDrawer.vue'
import TicketsStats from '../components/TicketsStats.vue'
import { useLabels } from '../composables/useLabels'
import { useOrgNames } from '../composables/useOrgNames'
import { useAppNames } from '../composables/useAppNames'
import { useClientScope } from '../composables/useClientScope'
import { fieldsFor } from '../fields'
import { PRIORITE_TONE, STATUT_TICKET_TONE, VERDICT_TONE } from '../tones'
import { api, ApiError } from '../api/client'

// Page « Tickets de détection » — même composition que Scénarios de menace : en-tête
// d'actions, note contextuelle, panneau de filtres repliable, bande KPI, tableau à
// tiroir. Chaque ligne est un angle mort constaté en exercice Purple et suivi jusqu'à
// la règle de détection.
//
// Le CRUD générique ne rend que les colonnes de `detection_ticket` : l'exercice, son
// RUN, l'audit et les applications viennent de /tickets-enriched, indexé ici par id de
// ticket. Le tableau reste maître de la liste (périmètre client envoyé au serveur) ;
// l'index n'est qu'une résolution de libellés, jamais un second jeu de lignes.
const { t } = useI18n()
const { enumLabel } = useLabels()
const { preload: preloadOrgs, orgName } = useOrgNames()
const { preload: preloadApps, appName } = useAppNames()
const scope = useClientScope()

const PRIORITES = ['P1', 'P2', 'P3', 'P4']
const STATUTS = ['ouvert', 'en_cours', 'traite', 'clos']

const tableRef = ref(null)
const allRows = computed(() => tableRef.value?.rows ?? [])

// --- Index enrichi : id de ticket -> rattachement Purple. ---
const enriched = ref({})
const ex = (r) => enriched.value[r?.id] || {}

// Applications de l'audit dont le ticket est issu. Le cache de useAppNames est un ref
// de module : la colonne et la recherche se recalculent d'elles-mêmes dès qu'il est
// rempli, sans attendre le chargement pour afficher la liste.
const appsOf = (r) => (ex(r).applications || []).map((id) => appName(id)).filter(Boolean)

async function loadEnriched() {
  try {
    const d = await api.get('/tickets-enriched')
    const m = {}
    for (const row of d.items || []) m[row.id] = row
    enriched.value = m
  } catch {
    // Dégradation silencieuse : la liste reste utilisable, les colonnes dérivées
    // affichent « — ». Un échec ici ne doit pas masquer les tickets eux-mêmes.
    enriched.value = {}
  }
}

function refreshAll() { tableRef.value?.load(); loadEnriched() }

// --- Filtres (tous client-side, aucun paramètre envoyé à l'API). ---
const showFilters = ref(false)
const q = ref('')
const fClients = ref([])
const fExos = ref([])
const fRuns = ref([])
const fPrio = ref([])
const fStatut = ref([])
const fRegle = ref([])   // 'avec' | 'sans'
const fTechs = ref([])
const fD3f = ref([])

function toggleIn(arr, val) { const i = arr.indexOf(val); if (i === -1) arr.push(val); else arr.splice(i, 1) }

const activeFilterCount = computed(() =>
  (fClients.value.length ? 1 : 0) + (fExos.value.length ? 1 : 0) + (fRuns.value.length ? 1 : 0) +
  (fPrio.value.length ? 1 : 0) + (fStatut.value.length ? 1 : 0) + (fRegle.value.length ? 1 : 0) +
  (fTechs.value.length ? 1 : 0) + (fD3f.value.length ? 1 : 0))

// Cumul avec le périmètre client du bandeau : intersection (cf. AuditsView).
const effClients = computed(() => scope.narrow(fClients.value))

const clientOptions = computed(() => {
  const seen = new Map()
  for (const r of allRows.value) if (r.client_id && !seen.has(r.client_id)) seen.set(r.client_id, orgName(r.client_id))
  return [...seen].sort((a, b) => String(a[1]).localeCompare(String(b[1])))
    .map(([id, label]) => ({ id, label }))
})
// L'exercice dépend du client sélectionné (filtre en cascade, cf. ExercicesView).
const exoOptions = computed(() => {
  const seen = new Map()
  for (const r of allRows.value) {
    if (effClients.value.length && !effClients.value.includes(r.client_id)) continue
    const e = ex(r)
    if (e.exercise_id && !seen.has(e.exercise_id)) seen.set(e.exercise_id, e.exercise_nom || e.exercise_id)
  }
  return [...seen].sort((a, b) => String(a[1]).localeCompare(String(b[1])))
    .map(([id, label]) => ({ id, label }))
})
const runOptions = computed(() => {
  const set = new Set()
  for (const r of allRows.value) { const n = ex(r).run_number; if (n != null) set.add(n) }
  return [...set].sort((a, b) => a - b)
})
// Un exercice retiré du périmètre ne doit pas continuer à filtrer à vide.
watch(fClients, () => {
  const valid = new Set(exoOptions.value.map((o) => o.id))
  fExos.value = fExos.value.filter((id) => valid.has(id))
}, { deep: true })

const hasRule = (r) => !!(r.regle_titre || r.regle)

const filterFn = (r) => {
  const e = ex(r)
  const needle = q.value.trim().toLowerCase()
  if (needle) {
    // Un seul appel à toLowerCase sur la chaîne entière. La forme concaténée
    // `…` + `…`.toLowerCase() ne minusculait que le second littéral : référence et
    // technique, écrites en capitales, restaient introuvables.
    const hay = [r.regle_titre, r.reference, r.technique_attack, r.description,
      e.exercise_nom, ...appsOf(r)].filter(Boolean).join(' ').toLowerCase()
    if (!hay.includes(needle)) return false
  }
  if (effClients.value.length && !effClients.value.includes(r.client_id)) return false
  if (fExos.value.length && !fExos.value.includes(e.exercise_id)) return false
  if (fRuns.value.length && !fRuns.value.includes(e.run_number)) return false
  if (fPrio.value.length && !fPrio.value.includes(r.priorite)) return false
  if (fStatut.value.length && !fStatut.value.includes(r.statut)) return false
  if (fRegle.value.length) {
    const want = fRegle.value.includes('avec')
    const dont = fRegle.value.includes('sans')
    // Les deux puces actives = aucun filtre (tout ticket a ou n'a pas de règle).
    if (!(want && dont) && hasRule(r) !== want) return false
  }
  if (fTechs.value.length && !fTechs.value.includes(r.technique_attack)) return false
  if (fD3f.value.length) {
    const mesures = Array.isArray(r.mesure_d3fend) ? r.mesure_d3fend : []
    if (!fD3f.value.some((m) => mesures.includes(m))) return false
  }
  return true
}

const filteredRows = computed(() => allRows.value.filter(filterFn))

// --- Colonnes : Règle, Client, Applications, Exercice, RUN, Priorité, Statut, Création. ---
const cols = computed(() => [
  {
    key: 'regle_titre', label: 'Règle',
    get: (r) => r.regle_titre,
    // La référence descend ici plutôt que d'occuper sa propre colonne : elle reste
    // l'identifiant de la ligne quand aucun titre de règle n'est encore rédigé. Son
    // dernier segment EST la technique (cf. _technique_token côté serveur), d'où le
    // repli — jamais les deux, ce serait « …_T1041 · T1041 ».
    sub: (r) => [r.reference || r.technique_attack, ...(r.mesure_d3fend || [])]
      .filter(Boolean).join(' · '),
  },
  { key: 'client_id', label: 'Client', org: true },
  // Applications de l'audit lié — même colonne dérivée que sur les Exercices Purple.
  { key: '_apps', label: 'Applications', get: (r) => appsOf(r).join(', ') },
  {
    key: '_exercice', label: 'Exercice Purple',
    get: (r) => ex(r).audit_nom,
    sub: (r) => ex(r).exercise_nom,
  },
  {
    key: '_run', label: 'RUN', pill: () => 'violet', center: true,
    get: (r) => (ex(r).run_number != null ? `RUN ${ex(r).run_number}` : null),
    // Le tri porte sur le nombre : « RUN 12 » se placerait avant « RUN 3 » en texte.
    sortBy: (r) => ex(r).run_number ?? null,
  },
  { key: 'priorite', label: 'Priorité', pill: (v) => PRIORITE_TONE[v] || 'gray', center: true },
  {
    key: 'statut', label: 'Statut', center: true,
    pill: (v) => STATUT_TICKET_TONE[v] || 'gray', format: enumLabel,
  },
  { key: 'created_at', label: 'Création', datetime: true },
])

// --- Actions de ligne : voir (même tiroir que le clic sur la ligne), télécharger. ---
const msg = ref(null)

// Téléchargement de la règle en texte brut : le contenu peut être du Sigma (YAML), de
// la KQL, de la SPL… — forcer une extension .yml serait un contresens.
function downloadRule(r) {
  msg.value = null
  if (!r.regle) { msg.value = { ok: false, text: t('views.tickets.download_none') }; return }
  const header = [r.regle_titre, r.reference].filter(Boolean).join(' — ')
  const body = header ? `# ${header}\n\n${r.regle}` : r.regle
  const blob = new Blob([body], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url; a.download = `${r.reference || 'regle'}.txt`; a.click()
  URL.revokeObjectURL(url)
}

const extraActions = computed(() => [
  { label: t('views.tickets.view'), icon: 'view', fn: (r) => tableRef.value?.openDetail(r) },
  { label: t('views.tickets.download'), icon: 'download', fn: downloadRule },
])

// --- Création : jamais libre, toujours depuis une étape en angle mort. ---
// Un ticket orphelin n'aurait ni exercice, ni RUN, ni application — colonnes vides et
// KPI de couverture faussés. Le sélecteur ne propose que les étapes `no_telemetry` du
// périmètre qui ne sont pas déjà source d'un ticket.
const gapOpen = ref(false)
const gapLoading = ref(false)
const gaps = ref([])
const gapPicked = ref(null)

async function openGapPicker() {
  gapOpen.value = true
  gapLoading.value = true
  try {
    const params = scope.appendTo(new URLSearchParams({ limit: 500 }))
    const d = await api.list('attack_steps', `?${params}`)
    const steps = Array.isArray(d) ? d : (d?.items ?? [])
    // Étapes déjà ticketées : on prend l'index enrichi (tous les tickets visibles en
    // RLS) et non les seules lignes du tableau, qui peuvent être élaguées par un filtre
    // de page — sinon un angle mort déjà couvert serait reproposé.
    const taken = new Set(
      [...Object.values(enriched.value), ...allRows.value]
        .map((x) => x.source_attack_step_id).filter(Boolean),
    )
    // L'exercice de l'étape est résolu depuis l'index enrichi quand un ticket du même
    // exercice existe déjà ; sinon on se contente du titre et de la technique.
    const exoById = {}
    for (const e of Object.values(enriched.value)) if (e.exercise_id) exoById[e.exercise_id] = e
    gaps.value = steps
      .filter((s) => s.verdict === 'no_telemetry' && !taken.has(s.id))
      .map((s) => ({ ...s, exo: exoById[s.exercise_id] || null }))
  } catch (e) {
    msg.value = { ok: false, text: e instanceof ApiError && e.status === 403 ? t('common.forbidden') : (e.message || 'Erreur.') }
    gaps.value = []
  } finally {
    gapLoading.value = false
  }
}

function pickGap(step) { gapPicked.value = step; gapOpen.value = false }

// Soumission surchargée : le formulaire n'expose pas l'étape source (elle vient du
// sélecteur), mais elle doit partir dans le payload — c'est elle qui fait dériver la
// référence TICK_… côté serveur.
async function submitFromGap(payload) {
  await api.create('tickets', {
    ...payload,
    client_id: gapPicked.value.client_id,
    source_attack_step_id: gapPicked.value.id,
  })
}

function onGapSaved() {
  gapPicked.value = null
  msg.value = { ok: true, text: t('views.tickets.created') }
  refreshAll()
}

onMounted(() => { preloadOrgs(); preloadApps(); loadEnriched() })
</script>

<template>
  <div>
    <div class="eyebrow">{{ t('views.tickets.eyebrow') }}</div>
    <h1>{{ t('views.tickets.title') }}</h1>
    <div class="subrow">
      <p class="subtitle">{{ t('views.tickets.subtitle') }}</p>
      <div class="acts">
        <label class="search">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.35-4.35"/></svg>
          <input v-model="q" type="search" :placeholder="t('views.tickets.search_ph')" />
        </label>
        <button class="filters-toggle" :class="{ open: showFilters }" @click="showFilters = !showFilters">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="4" y1="6" x2="20" y2="6"/><line x1="7" y1="12" x2="17" y2="12"/><line x1="10" y1="18" x2="14" y2="18"/></svg>
          {{ t('views.tickets.filters') }}
          <span v-if="activeFilterCount" class="count-badge sm">{{ activeFilterCount }}</span>
          <span class="chevron">{{ showFilters ? '⌃' : '⌄' }}</span>
        </button>
        <button class="btn btn-primary" @click="openGapPicker">+ {{ t('views.tickets.from_gap') }}</button>
        <button class="icon-btn" :title="t('common.refresh')" :aria-label="t('common.refresh')" @click="refreshAll">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>
        </button>
      </div>
    </div>

    <div class="note">
      <span class="lead">{{ t('views.tickets.note.lead') }}</span>
      <ul>
        <li><b>{{ t('views.tickets.note.origine_label') }}</b> {{ t('views.tickets.note.origine_text') }}</li>
        <li><b>{{ t('views.tickets.note.traitement_label') }}</b> {{ t('views.tickets.note.traitement_text') }}</li>
      </ul>
    </div>

    <p v-if="msg" :class="msg.ok ? 'ok' : 'err'">{{ msg.text }}</p>

    <div v-if="showFilters" class="filters-panel">
      <div class="f-row">
        <label class="f-label">{{ t('views.tickets.filter_client') }}</label>
        <RefacSelect :options="clientOptions" multiple v-model="fClients" :placeholder="t('views.tickets.filter_client_ph')" />
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.tickets.filter_exercice') }}</label>
        <RefacSelect :options="exoOptions" multiple v-model="fExos" :placeholder="t('views.tickets.filter_exercice_ph')" />
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.tickets.filter_run') }}</label>
        <div v-if="runOptions.length" class="chipset">
          <button v-for="n in runOptions" :key="n" type="button" :class="['chip-toggle', { on: fRuns.includes(n) }]" @click="toggleIn(fRuns, n)">{{ n }}</button>
        </div>
        <span v-else class="f-empty">{{ t('views.tickets.filter_run_none') }}</span>
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.tickets.filter_priorite') }}</label>
        <div class="chipset">
          <button v-for="p in PRIORITES" :key="p" type="button" :class="['chip-toggle', { on: fPrio.includes(p) }]" @click="toggleIn(fPrio, p)">{{ p }}</button>
        </div>
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.tickets.filter_statut') }}</label>
        <div class="chipset">
          <button v-for="s in STATUTS" :key="s" type="button" :class="['chip-toggle', { on: fStatut.includes(s) }]" @click="toggleIn(fStatut, s)">{{ enumLabel(s) }}</button>
        </div>
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.tickets.filter_regle') }}</label>
        <div class="chipset">
          <button type="button" :class="['chip-toggle', { on: fRegle.includes('avec') }]" @click="toggleIn(fRegle, 'avec')">{{ t('views.tickets.filter_regle_avec') }}</button>
          <button type="button" :class="['chip-toggle', { on: fRegle.includes('sans') }]" @click="toggleIn(fRegle, 'sans')">{{ t('views.tickets.filter_regle_sans') }}</button>
        </div>
      </div>
      <div class="f-row wide">
        <div class="pickers">
          <div class="pick">
            <label class="f-label">{{ t('views.tickets.filter_technique') }}</label>
            <RefPicker catalog="attack" multiple v-model="fTechs" :placeholder="t('views.tickets.filter_technique_ph')" />
          </div>
          <div class="pick">
            <label class="f-label">{{ t('views.tickets.filter_d3fend') }}</label>
            <RefPicker catalog="d3fend" multiple v-model="fD3f" :placeholder="t('views.tickets.filter_d3fend_ph')" />
          </div>
        </div>
      </div>
    </div>

    <TicketsStats :rows="filteredRows" />

    <!-- Pas de création directe depuis la barre du tableau : un ticket doit naître
         d'une étape en angle mort (bouton « Depuis un angle mort » de l'en-tête). -->
    <EntityTable ref="tableRef" entity="tickets" :columns="cols" title="ticket"
                 action-variant="icon" :show-toolbar="false" :allow-create="false"
                 :filter-fn="filterFn" :extra-actions="extraActions"
                 :drawer="TicketDrawer" @changed="loadEnriched" />

    <!-- Sélecteur d'angles morts non encore ticketés -->
    <DetailDrawer v-if="gapOpen" :title="t('views.tickets.gap.title')"
                  :subtitle="t('views.tickets.gap.subtitle')" @close="gapOpen = false">
      <p class="hint">{{ t('views.tickets.gap.hint') }}</p>
      <p v-if="gapLoading" class="muted">{{ t('common.loading') }}</p>
      <p v-else-if="!gaps.length" class="muted">{{ t('views.tickets.gap.empty') }}</p>
      <ul v-else class="gap-list">
        <li v-for="s in gaps" :key="s.id">
          <button type="button" class="gap-item" @click="pickGap(s)">
            <span class="gap-main">
              <span class="gap-title">{{ s.titre || s.technique || '—' }}</span>
              <span class="gap-meta">
                {{ orgName(s.client_id) }}
                <template v-if="s.exo"> · {{ s.exo.exercise_nom }} · RUN {{ s.exo.run_number }}</template>
              </span>
            </span>
            <span class="pill pill-violet">{{ s.technique || '—' }}</span>
            <span :class="['pill', 'pill-' + (VERDICT_TONE[s.verdict] || 'gray')]">{{ enumLabel(s.verdict) }}</span>
          </button>
        </li>
      </ul>
    </DetailDrawer>

    <!-- Formulaire de création, étape source imposée par le sélecteur -->
    <EntityForm v-if="gapPicked" entity="tickets" :fields="fieldsFor('tickets')"
                :title="t('views.tickets.gap.form_title')"
                :prefill="{ client_id: gapPicked.client_id, technique_attack: gapPicked.technique }"
                :hidden="['client_id']"
                :submit-override="submitFromGap"
                @saved="onGapSaved" @close="gapPicked = null" />
  </div>
</template>

<style scoped>
.subrow{display:flex;align-items:center;justify-content:space-between;gap:16px;margin:8px 0 0}
.subtitle{font-size:13px;color:var(--muted);margin:0;flex:1;min-width:0}
.note{margin:16px 0 4px;color:var(--muted);font-size:12.5px;line-height:1.55;
  border-left:3px solid var(--violet);padding:2px 0 2px 14px;max-width:92ch}
.note .lead{color:var(--text);font-weight:500}
.note ul{margin:6px 0 0;padding-left:18px}
.note li{margin:3px 0}
.note b{color:var(--c-violet-tx);font-weight:600}
.acts{display:flex;gap:8px;align-items:center;flex-wrap:wrap;flex-shrink:0}
.acts .btn{height:34px;display:inline-flex;align-items:center}
.search{display:inline-flex;align-items:center;gap:7px;height:34px;border:1px solid var(--border);
  background:var(--surface);border-radius:var(--r-pill);padding:0 12px;color:var(--faint);
  transition:border-color var(--t) var(--ease)}
.search:focus-within{border-color:var(--violet)}
.search input{border:none;background:transparent;outline:none;color:var(--text);font-size:13px;width:170px}
.search input::placeholder{color:var(--faint)}
.icon-btn{width:34px;height:34px;border:1px solid var(--border);background:var(--surface);color:var(--muted);
  border-radius:var(--r-pill);display:inline-flex;align-items:center;justify-content:center;cursor:pointer;
  transition:border-color var(--t) var(--ease), color var(--t) var(--ease)}
.icon-btn:hover{border-color:var(--violet-accent);color:var(--violet-accent)}
.filters-toggle{display:inline-flex;align-items:center;gap:8px;height:34px;border:1px solid var(--violet);
  background:var(--c-violet-bg);color:var(--violet-accent);border-radius:var(--r-pill);
  padding:0 14px;font-size:13px;font-weight:600;cursor:pointer}
.filters-toggle .chevron{font-size:11px;margin-left:2px}
.chevron{font-size:11px}
.filters-panel{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:18px;
  padding:16px;margin:12px 0 0;border:1px solid var(--border);border-radius:var(--r-card);background:var(--surface-2)}
.f-row{display:flex;flex-direction:column;gap:6px}
.f-row.wide{grid-column:1/-1;border-top:1px solid var(--border-2);padding-top:12px}
.pickers{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:18px}
.pick{display:flex;flex-direction:column;gap:6px;max-width:420px}
.f-label{font-family:var(--font-eyebrow);text-transform:uppercase;letter-spacing:.04em;font-size:10.5px;color:var(--faint);font-weight:var(--eyebrow-weight)}
.f-empty{font-size:12px;color:var(--faint)}
.chipset{display:flex;flex-wrap:wrap;gap:8px}
.chip-toggle{border:1px solid var(--border);background:var(--surface);color:var(--muted);
  border-radius:var(--r-pill);padding:6px 14px;font-size:12.5px;cursor:pointer;transition:border-color var(--t) var(--ease)}
.chip-toggle:hover{border-color:var(--violet)}
.chip-toggle.on{background:var(--c-violet-bg);border-color:var(--c-violet-bd);color:var(--c-violet-tx);font-weight:600}
.count-badge{display:inline-flex;align-items:center;justify-content:center;min-width:20px;height:20px;
  border-radius:99px;background:var(--surface-3);color:var(--text);font-size:11px;font-family:var(--font-data);padding:0 6px;margin-left:4px}
.count-badge.sm{min-width:16px;height:16px;font-size:10px;background:var(--violet);color:#fff}
.err{color:var(--red);font-size:13px;margin:10px 0 0}
.ok{color:var(--green);font-size:13px;margin:10px 0 0}
/* Sélecteur d'angles morts */
.hint{font-size:12px;color:var(--faint);margin:0 0 12px}
.gap-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:8px}
.gap-item{display:flex;align-items:center;gap:10px;width:100%;text-align:left;cursor:pointer;
  border:1px solid var(--border);background:var(--surface);border-radius:var(--r-card);padding:10px 12px;
  transition:border-color var(--t) var(--ease)}
.gap-item:hover{border-color:var(--violet)}
.gap-main{flex:1;min-width:0}
.gap-title{display:block;font-size:13px;color:var(--heading);font-weight:600}
.gap-meta{display:block;font-size:11.5px;color:var(--muted);margin-top:2px}
</style>
