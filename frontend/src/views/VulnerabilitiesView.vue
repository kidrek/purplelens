<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { api, ApiError } from '../api/client'
import { useClientScope } from '../composables/useClientScope'
import { useLabels } from '../composables/useLabels'
import { useOrgNames } from '../composables/useOrgNames'
import { fieldsFor } from '../fields'
import EntityForm from '../components/EntityForm.vue'
import RefacSelect from '../components/RefacSelect.vue'
import VulnDrawer from '../components/VulnDrawer.vue'
import DetailDrawer from '../components/DetailDrawer.vue'
import VulnerabilitiesStats from '../components/VulnerabilitiesStats.vue'
const { t } = useI18n()
const { enumLabel } = useLabels()
const { preload: preloadOrgs, orgName } = useOrgNames()

// Vue vulnérabilités enrichie, portée à l'identique de la maquette (capture d'écran) :
// carte « Vulnérabilités & écarts », filtres repliables (CVE ID, clients, applications,
// sévérité/SLA/statut en puces), colonnes Client/Applications (résolues depuis l'audit
// lié)/Statut, actions de ligne réduites à Modifier/Supprimer (le reste — CIRCL, détail —
// se fait depuis le drawer). Tout reste cloisonné RLS.
const scope = useClientScope()
const items = ref([])
const loading = ref(true)
const msg = ref(null)

// Référentiels locaux pour les filtres et l'affichage (Client/Applications résolus).
const allOrgOptions = ref([])
const appOptions = ref([])
const appMap = ref({})

// Recherche du haut (barre d'actions) : nom + CVE, à l'image de la page Ressources.
const q = ref('')
// Filtres repliables : clients/applications en autocomplétion multi-valeurs,
// sévérité/SLA/statut/KEV/SSVC en puces à sélection multiple.
const fClients = ref([])
const fApps = ref([])
const fSeverites = ref([])
const fSlas = ref([])
const fStatuts = ref([])
const fKev = ref([])
const fSsvc = ref([])
const showFilters = ref(false)
const activeFilterCount = computed(() =>
  fClients.value.length + fApps.value.length + fSeverites.value.length +
  fSlas.value.length + fStatuts.value.length + fKev.value.length + fSsvc.value.length)

// Cumul avec le périmètre client du header : intersection (cf. AuditsView). La liste
// enrichie est chargée en entier puis filtrée ici — /vulnerabilities-enriched ne prend
// pas de paramètre et reste cloisonnée RLS.
const orgOptions = computed(() => (scope.active.value ? scope.options.value : allOrgOptions.value))
const effClients = computed(() => scope.narrow(fClients.value))

function toggleIn(arr, val) {
  const i = arr.indexOf(val)
  if (i === -1) arr.push(val)
  else arr.splice(i, 1)
}

const STATUT_VULN = ['ouverte', 'en_cours', 'corrigee', 'acceptee', 'faux_positif']
const SLA_LEVELS = ['P1', 'P2', 'P3', 'P4']
const SEVERITES = ['basse', 'moyenne', 'haute', 'critique']
const KEV_FLAGS = ['kev', 'ransomware']
const SSVC_DECISIONS = ['Act', 'Attend', 'Track*', 'Track']
// Légende SSVC : les puces restent brutes ; on n'affiche la définition que des décisions
// cochées (valeurs officielles CISA/CMU-SEI, cf. compute_ssvc côté backend).
const SSVC_KEY = { Act: 'act', Attend: 'attend', 'Track*': 'track_star', Track: 'track' }
const ssvcLegend = computed(() =>
  fSsvc.value.map((s) => ({ key: s, desc: t('views.vulnerabilities.ssvc.' + SSVC_KEY[s]) })))

// Modales
const showForm = ref(false)
const editRecord = ref(null)
const enrichFor = ref(null) // vuln en cours d'enrichissement (manuel)
const detailFor = ref(null) // vuln affichée en drawer de détail
const editBusy = ref(null)  // id de la vuln en cours de chargement pour édition

const SEV_TONE = { critique: 'red', haute: 'amber', elevee: 'amber', moyenne: 'cyan', basse: 'green' }
const STATUT_TONE = { ouverte: 'red', en_cours: 'cyan', corrigee: 'green', acceptee: 'gray', faux_positif: 'gray' }
const VEX = ['', 'affected', 'not_affected', 'fixed', 'under_investigation']
const VEX_LABEL = { affected: 'Affecté', not_affected: 'Non affecté', fixed: 'Corrigé', under_investigation: 'En analyse' }

const enrich = reactive({ kev: false, kev_ransomware: false, epss_score: null, epss_percentile: null, vex_status: '' })

async function load() {
  loading.value = true
  try { items.value = (await api.get('/vulnerabilities-enriched')).items }
  catch (e) { msg.value = { kind: 'ko', text: e.message } }
  finally { loading.value = false }
}

async function loadFilterOptions() {
  try {
    const rows = await api.list('organisations')
    const list = Array.isArray(rows) ? rows : (rows.items ?? [])
    allOrgOptions.value = list.map((o) => ({ id: o.id, label: `${o.code || ''} ${o.nom}`.trim() }))
  } catch { allOrgOptions.value = [] }
  try {
    const rows = await api.list('applications')
    const list = Array.isArray(rows) ? rows : (rows.items ?? [])
    appOptions.value = list.map((a) => ({ id: a.id, label: a.nom }))
    appMap.value = Object.fromEntries(list.map((a) => [a.id, a.nom]))
  } catch { appOptions.value = []; appMap.value = {} }
}
// Résolution des noms d'application. Ce que /vulnerabilities-enriched fournit dans
// v.applications vient désormais de l'audit lié (audit.applications) — c'est ce que
// l'utilisateur voit et filtre ici, pas un champ propre à la vulnérabilité (qu'aucun
// formulaire ne permettait de renseigner : la colonne restait vide auparavant).
function appNames(ids) {
  if (!ids || !ids.length) return '—'
  return ids.map((id) => appMap.value[id] || id).join(', ')
}

const filtered = computed(() => items.value.filter((v) => {
  const needle = q.value.trim().toLowerCase()
  if (needle) {
    const h = `${v.cve || ''} ${v.titre || ''}`.toLowerCase()
    if (!h.includes(needle)) return false
  }
  if (effClients.value.length && !effClients.value.includes(v.client_id)) return false
  if (fApps.value.length && !(v.applications || []).some((a) => fApps.value.includes(a))) return false
  if (fSeverites.value.length && !fSeverites.value.includes(v.severite)) return false
  if (fSlas.value.length && !fSlas.value.includes(v.sla_niveau)) return false
  if (fStatuts.value.length && !fStatuts.value.includes(v.statut)) return false
  if (fKev.value.includes('kev') && !v.kev) return false
  if (fKev.value.includes('ransomware') && !v.kev_ransomware) return false
  if (fSsvc.value.length && !fSsvc.value.includes(v.ssvc_decision)) return false
  return true
}))

function openNew() { editRecord.value = null; showForm.value = true }
async function openEdit(v) {
  // La ligne de la liste vient de /vulnerabilities-enriched (projection partielle :
  // KEV/EPSS/SSVC/SLA...) — elle ne porte pas description/impact_metier/techniques/
  // decouvreur_id/phase_decouverte/etc. Sans ce rechargement, le formulaire d'édition
  // affichait ces champs vides alors que les données existaient bien en base.
  editBusy.value = v.id
  try {
    editRecord.value = await api.get(`/vulnerabilities/${v.id}`)
  } catch (e) {
    msg.value = { kind: 'ko', text: e.message || "Impossible de charger la vulnérabilité." }
    editBusy.value = null
    return
  }
  editBusy.value = null
  showForm.value = true
}
function onSaved() { showForm.value = false; load() }

async function removeVuln(v) {
  if (!window.confirm(`Supprimer « ${v.titre} » ? Cette action est journalisée.`)) return
  try {
    await api.remove('vulnerabilities', v.id)
    await load()
  } catch (e) {
    msg.value = { kind: 'ko', text: e instanceof ApiError && e.status === 403 ? 'Suppression refusée.' : (e.message || 'Erreur.') }
  }
}

function openEnrich(v) {
  enrichFor.value = v
  Object.assign(enrich, {
    kev: !!v.kev, kev_ransomware: !!v.kev_ransomware,
    epss_score: v.epss_score, epss_percentile: v.epss_percentile,
    vex_status: v.vex_status || '',
  })
}
async function saveEnrich() {
  msg.value = null
  try {
    const r = await api.put(`/vulnerabilities/${enrichFor.value.id}/enrichment`, {
      kev: enrich.kev, kev_ransomware: enrich.kev_ransomware,
      epss_score: enrich.epss_score !== '' ? Number(enrich.epss_score) : null,
      epss_percentile: enrich.epss_percentile !== '' ? Number(enrich.epss_percentile) : null,
      vex_status: enrich.vex_status || null,
    })
    msg.value = { kind: 'ok', text: `Enrichi — décision SSVC : ${r.ssvc_decision}.` }
    enrichFor.value = null
    await load()
  } catch (e) {
    msg.value = { kind: 'ko', text: e instanceof ApiError && e.status === 403 ? 'Enrichissement réservé (droit d’édition).' : (e.message || 'Erreur.') }
  }
}

// Export CSV de la vue courante (respecte les filtres actifs), séparé de l'export STIX
// (qui n'a pas de sens ici — ce ne sont pas des scénarios).
function downloadCsv(rows, filename) {
  const headers = ['Nom', 'CVE', 'Client', 'Applications', 'Sévérité', 'CVSS', 'SLA', 'Statut']
  const esc = (s) => `"${String(s ?? '').replace(/"/g, '""')}"`
  const lines = [headers.join(',')]
  for (const v of rows) {
    lines.push([
      v.titre, v.cve || '', v.client_id ? orgName(v.client_id) : '', appNames(v.applications),
      v.severite ? enumLabel(v.severite) : '', v.cvss_score ?? '', v.sla_niveau || '',
      v.statut ? enumLabel(v.statut) : '',
    ].map(esc).join(','))
  }
  const blob = new Blob(['\uFEFF' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url; a.download = filename; a.click()
  URL.revokeObjectURL(url)
}
function exportCsv() { downloadCsv(filtered.value, 'vulnerabilites.csv') }

// Filtre client amorcé depuis l'URL — le tiroir Organisation renvoie ici avec
// ?client_id=<id> pour la liste exhaustive de cette organisation. On déplie le panneau de
// filtres : replié (défaut), un filtre actif invisible donnerait une liste tronquée sans
// explication, alors qu'ouvert la puce du client se voit et se retire d'un clic.
const route = useRoute()
function applyQueryFilters() {
  const q = route.query.client_id
  if (!q) return
  fClients.value = Array.isArray(q) ? q.filter(Boolean) : [q]
  showFilters.value = true
}

onMounted(async () => {
  applyQueryFilters()
  await Promise.all([load(), loadFilterOptions(), preloadOrgs()])
})
</script>

<template>
  <div>
    <div class="eyebrow">{{ t('views.vulnerabilities.eyebrow') }}</div>
    <h1>{{ t('views.vulnerabilities.title') }}</h1>
    <div class="subrow">
      <p class="subtitle">{{ t('views.vulnerabilities.subtitle') }}</p>
      <div class="acts">
        <label class="search">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.35-4.35"/></svg>
          <input v-model="q" type="search" :placeholder="t('views.vulnerabilities.search_ph')" />
        </label>
        <button class="filters-toggle" :class="{ open: showFilters }" @click="showFilters = !showFilters">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="4" y1="6" x2="20" y2="6"/><line x1="7" y1="12" x2="17" y2="12"/><line x1="10" y1="18" x2="14" y2="18"/></svg>
          {{ t('views.vulnerabilities.filters') }}
          <span v-if="activeFilterCount" class="count-badge sm">{{ activeFilterCount }}</span>
          <span class="chevron">{{ showFilters ? '⌃' : '⌄' }}</span>
        </button>
        <button class="btn btn-primary" @click="openNew">+ {{ t('common.new') }}</button>
        <button class="icon-btn" :title="t('common.refresh')" :aria-label="t('common.refresh')" @click="load">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>
        </button>
      </div>
    </div>

    <div class="note">
      <span class="lead">{{ t('views.vulnerabilities.note.lead') }}</span>
      <ul>
        <li><b>{{ t('views.vulnerabilities.note.sla_label') }}</b> {{ t('views.vulnerabilities.note.sla_text') }}</li>
        <li><b>{{ t('views.vulnerabilities.note.cti_label') }}</b> {{ t('views.vulnerabilities.note.cti_text') }}</li>
      </ul>
    </div>

    <div v-if="showFilters" class="filters-panel">
      <div class="f-row">
        <label class="f-label">{{ t('views.vulnerabilities.filter_clients') }}</label>
        <RefacSelect :options="orgOptions" multiple :placeholder="t('views.vulnerabilities.filter_clients_ph')" v-model="fClients" />
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.vulnerabilities.filter_apps') }}</label>
        <RefacSelect :options="appOptions" multiple :placeholder="t('views.vulnerabilities.filter_apps_ph')" v-model="fApps" />
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.vulnerabilities.filter_severite') }}</label>
        <div class="chipset">
          <button v-for="s in SEVERITES" :key="s" type="button"
                  :class="['chip-toggle', { on: fSeverites.includes(s) }]" @click="toggleIn(fSeverites, s)">
            {{ enumLabel(s) }}
          </button>
        </div>
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.vulnerabilities.filter_sla') }}</label>
        <div class="chipset">
          <button v-for="p in SLA_LEVELS" :key="p" type="button"
                  :class="['chip-toggle', { on: fSlas.includes(p) }]" @click="toggleIn(fSlas, p)">{{ p }}</button>
        </div>
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.vulnerabilities.filter_statut') }}</label>
        <div class="chipset">
          <button v-for="st in STATUT_VULN" :key="st" type="button"
                  :class="['chip-toggle', { on: fStatuts.includes(st) }]" @click="toggleIn(fStatuts, st)">
            {{ enumLabel(st) }}
          </button>
        </div>
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.vulnerabilities.filter_kev') }}</label>
        <div class="chipset">
          <button v-for="k in KEV_FLAGS" :key="k" type="button"
                  :class="['chip-toggle', { on: fKev.includes(k) }]" @click="toggleIn(fKev, k)">
            {{ k === 'kev' ? t('views.vulnerabilities.filter_kev_only') : t('views.vulnerabilities.filter_kev_ransom') }}
          </button>
        </div>
      </div>
      <div class="f-row">
        <label class="f-label">{{ t('views.vulnerabilities.filter_ssvc') }}</label>
        <div class="chipset">
          <button v-for="s in SSVC_DECISIONS" :key="s" type="button"
                  :class="['chip-toggle', { on: fSsvc.includes(s) }]" @click="toggleIn(fSsvc, s)">{{ s }}</button>
        </div>
        <div v-if="ssvcLegend.length" class="ssvc-legend">
          <div v-for="l in ssvcLegend" :key="l.key" class="lrow">
            <span class="lk">{{ l.key }}</span><span class="ld">{{ l.desc }}</span>
          </div>
        </div>
      </div>
    </div>

    <VulnerabilitiesStats :items="filtered" />

    <p v-if="msg" :class="['msg', msg.kind]">{{ msg.text }}</p>

    <div class="panel">
      <div class="panel-head">
        <div class="panel-title">{{ t('views.vulnerabilities.title') }}</div>
        <div class="panel-meta">
          <button class="btn export-btn" @click="exportCsv">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/></svg>
            Exporter
          </button>
          <span class="count-badge">{{ filtered.length }}</span> vulnérabilité(s)
        </div>
      </div>

      <p v-if="loading" class="muted">{{ t('common.loading') }}</p>
      <p v-else-if="!filtered.length" class="muted">{{ t('vv.none_match') }}</p>

      <table v-else class="vtable">
        <thead><tr>
          <th>{{ t('fields.nom') }}</th><th>CVE</th><th>Client</th><th>Applications</th>
          <th>{{ t('fields.severite') }}</th><th>CVSS</th><th>SLA</th>
          <th>{{ t('fields.statut') }}</th><th></th>
        </tr></thead>
        <tbody>
          <tr v-for="v in filtered" :key="v.id" class="row-clickable" :class="{ over: v.sla_overdue }" @click="detailFor = v">
            <td class="nom">{{ v.titre }}</td>
            <td class="cve-cell">
              <span v-if="v.cve">{{ v.cve }}</span><span v-else class="faint">–</span>
              <span v-if="v.kev" class="kev-dot" :title="v.kev_ransomware ? 'CISA KEV — utilisée par des rançongiciels' : 'CISA KEV'"></span>
            </td>
            <td>{{ v.client_id ? orgName(v.client_id) : '—' }}</td>
            <td class="apps-cell">{{ appNames(v.applications) }}</td>
            <td><span :class="['pill', 'pill-' + (SEV_TONE[String(v.severite).toLowerCase()] || 'gray')]">{{ enumLabel(v.severite) }}</span></td>
            <td class="cvss">{{ v.cvss_score != null ? v.cvss_score.toFixed(1) : '—' }}</td>
            <td><span v-if="v.sla_niveau" :class="['pill', v.sla_overdue ? 'pill-red' : 'pill-gray']">{{ v.sla_niveau }}<span v-if="v.sla_overdue"> !</span></span>
              <span v-else class="faint">—</span>
            </td>
            <td><span :class="['pill', 'pill-' + (STATUT_TONE[v.statut] || 'gray')]">{{ enumLabel(v.statut) }}</span></td>
            <td class="ta" @click.stop>
              <button class="icon-btn-sm" title="Modifier" :disabled="editBusy === v.id" @click="openEdit(v)">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
              </button>
              <button class="icon-btn-sm danger" title="Supprimer" @click="removeVuln(v)">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Formulaire création/édition -->
    <EntityForm
      v-if="showForm" entity="vulnerabilities" :fields="fieldsFor('vulnerabilities')"
      :record="editRecord" :title="editRecord ? 'Modifier la vulnérabilité' : 'Nouvelle vulnérabilité'"
      @saved="onSaved" @close="showForm = false"
    />

    <!-- Détail (drawer) : CIRCL, enrichissement manuel et édition s'y font désormais -->
    <VulnDrawer v-if="detailFor" :vuln="detailFor" @close="detailFor = null"
      @saved="load"
      @edit="(v) => { detailFor = null; openEdit(v) }"
      @manual-enrich="(v) => { detailFor = null; openEnrich(v) }" />

    <!-- Éditeur d'enrichissement manuel -->
    <DetailDrawer v-if="enrichFor" :title="'Enrichissement — ' + enrichFor.titre"
                  subtitle="Vulnérabilité" @close="enrichFor = null">
      <p class="hint">CVSS {{ enrichFor.cvss_score != null ? enrichFor.cvss_score.toFixed(1) : '—' }} · la décision SSVC est recalculée automatiquement (CVSS + KEV + EPSS).</p>
      <div class="egrid">
        <label class="chk"><input type="checkbox" v-model="enrich.kev" /> Présente au catalogue CISA KEV (exploitation active)</label>
        <label class="chk"><input type="checkbox" v-model="enrich.kev_ransomware" :disabled="!enrich.kev" /> Utilisée par des rançongiciels</label>
        <div class="frow"><label>Score EPSS (0–1)</label><input class="field" type="number" step="0.001" min="0" max="1" v-model="enrich.epss_score" /></div>
        <div class="frow"><label>Percentile EPSS (0–1)</label><input class="field" type="number" step="0.001" min="0" max="1" v-model="enrich.epss_percentile" /></div>
        <div class="frow"><label>{{ t('fields.statut') }} VEX</label>
          <select class="field" v-model="enrich.vex_status">
            <option v-for="x in VEX" :key="x" :value="x">{{ x ? (VEX_LABEL[x] || x) : '—' }}</option>
          </select>
        </div>
      </div>
      <template #footer>
        <button class="btn" @click="enrichFor = null">{{ t('common.cancel') }}</button>
        <button class="btn btn-primary" @click="saveEnrich">{{ t('common.save') }}</button>
      </template>
    </DetailDrawer>
  </div>
</template>

<style scoped>
.subrow{display:flex;align-items:center;justify-content:space-between;gap:24px;margin:8px 0 0}
.subtitle{font-size:13px;color:var(--muted);margin:0;flex:1;min-width:0}
.acts{display:flex;gap:8px;align-items:center;flex-shrink:0}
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
.note{margin:16px 0 4px;color:var(--muted);font-size:12.5px;line-height:1.55;
  border-left:3px solid var(--violet);padding:2px 0 2px 14px;max-width:92ch}
.note .lead{color:var(--text);font-weight:500}
.note ul{margin:6px 0 0;padding-left:18px}
.note li{margin:3px 0}
.note b{color:var(--c-violet-tx);font-weight:600}
.msg{font-size:13px;margin:8px 0} .msg.ok{color:var(--green)} .msg.ko{color:var(--red)} .msg.warn{color:var(--amber)}

.panel{margin-top:16px}
.panel-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px}
.panel-title{font-family:var(--font-display);color:var(--heading);font-weight:600;font-size:15px}
.panel-meta{display:flex;align-items:center;gap:10px;font-size:12px;color:var(--faint)}
.export-btn{display:inline-flex;align-items:center;gap:6px;height:30px;padding:0 12px;font-size:12.5px;
  background:transparent;color:var(--muted)}
.export-btn:hover{border-color:var(--violet);color:var(--violet-accent)}
.count-badge{display:inline-flex;align-items:center;justify-content:center;min-width:20px;height:20px;
  border-radius:99px;background:var(--surface-3);color:var(--text);font-size:11px;font-family:var(--font-data);padding:0 6px;margin-left:4px}
.count-badge.sm{min-width:16px;height:16px;font-size:10px;background:var(--violet);color:#fff}

.filters-toggle{display:inline-flex;align-items:center;gap:8px;height:34px;border:1px solid var(--violet);
  background:var(--c-violet-bg);color:var(--violet-accent);border-radius:var(--r-pill);
  padding:0 14px;font-size:13px;font-weight:600;cursor:pointer}
.filters-toggle .chevron{font-size:11px;margin-left:2px}
.filters-panel{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:18px;
  padding:16px;margin:16px 0 0;border:1px solid var(--border);border-radius:var(--r-card);background:var(--surface-2)}
.f-row{display:flex;flex-direction:column;gap:6px}
.f-label{font-family:var(--font-eyebrow);text-transform:uppercase;letter-spacing:.04em;font-size:10.5px;color:var(--faint);font-weight:var(--eyebrow-weight)}
.chipset{display:flex;flex-wrap:wrap;gap:8px}
.chip-toggle{border:1px solid var(--border);background:var(--surface);color:var(--muted);
  border-radius:var(--r-pill);padding:6px 14px;font-size:12.5px;cursor:pointer;transition:border-color var(--t) var(--ease)}
.chip-toggle:hover{border-color:var(--violet)}
.chip-toggle.on{background:var(--c-violet-bg);border-color:var(--c-violet-bd);color:var(--c-violet-tx);font-weight:600}
.ssvc-legend{margin-top:10px;display:flex;flex-direction:column;gap:6px;border:1px solid var(--border-2);
  border-radius:var(--r-mini);background:var(--field);padding:9px 11px}
.ssvc-legend .lrow{display:flex;gap:8px;align-items:baseline;font-size:12px;line-height:1.4}
.ssvc-legend .lk{font-family:var(--font-data);font-size:11.5px;font-weight:500;color:var(--c-violet-tx);flex:0 0 auto;min-width:48px}
.ssvc-legend .ld{color:var(--muted)}

/* Le gabarit du tableau (th/td, survol, .row-clickable, .icon-btn-sm) vient de
   styles/base.css. Ne restent ici que les règles propres aux vulnérabilités :
   surlignage des SLA dépassés, pastille KEV, troncature de la colonne applications. */
.vtable{margin-top:14px}
.vtable tr.over td{background:var(--c-red-bg)}
.vtable .nom{color:var(--heading);font-weight:600}
/* Le dépassement de SLA prime sur le survol : la ligne reste rouge au passage souris. */
.vtable tr.over.row-clickable:hover td{background:var(--c-red-bg)}
/* Le score reste dans la police du corps ; seuls les chiffres passent en chasse
   tabulaire pour que la virgule s'aligne d'une ligne à l'autre. */
.cvss{font-variant-numeric:tabular-nums}
.cve-cell{white-space:nowrap}
.cve-cell span{vertical-align:middle}
.kev-dot{width:6px;height:6px;border-radius:50%;background:var(--red);
  display:inline-block;vertical-align:middle;margin-left:5px}
.apps-cell{color:var(--muted);max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

.ta{text-align:right;white-space:nowrap}
.ta .icon-btn-sm{vertical-align:middle}
.ta .icon-btn-sm + .icon-btn-sm{margin-left:6px}

.hint{font-size:12px;color:var(--faint);margin-bottom:12px}
.egrid{display:flex;flex-direction:column;gap:12px}
.chk{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--text)}
.frow{display:flex;flex-direction:column;gap:4px}
.frow label{font-size:12px;color:var(--muted)}
@media (max-width:820px){ .apps-cell{max-width:120px} }
</style>
