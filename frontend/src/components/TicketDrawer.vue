<script setup>
import { computed, onMounted, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { api } from '../api/client'
import { useLabels } from '../composables/useLabels'
import { useOrgNames } from '../composables/useOrgNames'
import { useAppNames } from '../composables/useAppNames'
import { icons } from '../icons'
import { PRIORITE_TONE, STATUT_TICKET_TONE, VERDICT_TONE } from '../tones'
import DetailDrawer from './DetailDrawer.vue'
import MitreRefs from './MitreRefs.vue'

// Fiche d'un ticket de détection, en lecture seule : d'où vient l'angle mort (audit,
// exercice Purple, RUN, étape source), depuis quand il est ouvert, et où en est la
// détection (mesure D3FEND, règle).
//
// Le tiroir est AUTONOME : il recharge son propre rattachement plutôt que de dépendre
// d'un index construit par la liste. Il peut ainsi être ouvert depuis ailleurs (lien
// profond, autre tiroir) sans arriver vide — même contrat que VulnDrawer.
const props = defineProps({ record: { type: Object, required: true } })
const emit = defineEmits(['close', 'edit'])

const { t, locale } = useI18n()
const { enumLabel } = useLabels()
const { preload: preloadOrgs, orgName } = useOrgNames()
const { preload: preloadApps, appName } = useAppNames()

const META_ICONS = {
  organisation: icons.building,
  audit: icons.clipboard,
  exercice: icons.loop,
  run: icons.target,
  verdict: icons.shield,
  etape: icons.swords,
  technique: icons.bug,
  applications: icons.app,
}

const r = computed(() => props.record)
const ctx = ref({})            // ligne enrichie (audit, exercice, RUN, étape…)
const runs = ref([])           // [{ run_number, date, verdict, isOrigin }]
const loading = ref(true)

// Initiales du client pour le glyphe : un ticket n'a pas de nom court, l'ancrage
// visuel utile est l'organisation (même calcul que la fiche Application).
const org = computed(() => orgName(r.value.client_id))
const initials = computed(() => {
  const src = String(org.value || '?').trim()
  const words = src.split(/\s+/).filter(Boolean)
  const raw = words.length >= 2 ? words[0][0] + words[1][0] : src.slice(0, 2)
  return raw.toUpperCase()
})

const mesures = computed(() => (Array.isArray(r.value.mesure_d3fend) ? r.value.mesure_d3fend : []))
const apps = computed(() => (ctx.value.applications || []).map((id) => appName(id)))
const hasRule = computed(() => !!r.value.regle)

const DAY = 86400000
function ageDays(src) {
  if (!src) return null
  const ms = Date.now() - new Date(src).getTime()
  return Number.isFinite(ms) ? Math.max(0, Math.floor(ms / DAY)) : null
}
const age = computed(() => ageDays(r.value.gap_decouvert_le || r.value.created_at))

// Horodatage complet avec fuseau, comme les colonnes { datetime } d'EntityTable : sur
// un ticket, l'écart découverte → validation se compte en heures autant qu'en jours.
function fmtDateTime(v) {
  if (!v) return '—'
  const d = new Date(v)
  if (Number.isNaN(d.getTime())) return String(v)
  const loc = locale.value === 'en' ? 'en-GB' : 'fr-FR'
  const date = d.toLocaleDateString(loc, { day: '2-digit', month: '2-digit', year: 'numeric' })
  const time = d.toLocaleTimeString(loc, { hour: '2-digit', minute: '2-digit' })
  const off = -d.getTimezoneOffset() / 60
  return `${date} ${time} (UTC${off >= 0 ? '+' : ''}${off})`
}
function fmtMonth(v) {
  if (!v) return ''
  const d = new Date(v)
  if (Number.isNaN(d.getTime())) return ''
  return d.toLocaleDateString(locale.value === 'en' ? 'en-GB' : 'fr-FR', { month: '2-digit', year: 'numeric' })
}

// --- Bande RUN : le verdict de CETTE technique, RUN par RUN. ---
// Plus récent en tête : l'état actuel de la détection est ce qu'on veut voir sans
// défiler. (À l'inverse d'ExerciceDrawer, dont la liste croissante porte une courbe
// de tendance qui se lit de gauche à droite.)
async function loadRuns(auditId, technique) {
  if (!auditId || !technique) { runs.value = []; return }
  const unwrap = (d) => (Array.isArray(d) ? d : (d?.items ?? []))
  const exos = unwrap(await api.list('exercices', `?audit_id=${auditId}`).catch(() => []))
  const out = await Promise.all(exos.map(async (e) => {
    const steps = unwrap(await api.list('attack_steps', `?exercise_id=${e.id}`).catch(() => []))
    const step = steps.find((s) => s.technique === technique)
    return {
      id: e.id,
      run_number: e.run_number ?? 0,
      date: e.date,
      verdict: step?.verdict || null,   // null => la technique n'a pas été jouée sur ce RUN
      isOrigin: e.id === ctx.value.exercise_id,
    }
  }))
  runs.value = out.sort((a, b) => b.run_number - a.run_number)
}

const runsSummary = computed(() => {
  const played = runs.value.filter((x) => x.verdict)
  const covered = played.filter((x) => x.verdict === 'prevented' || x.verdict === 'alerted').length
  const blind = played.filter((x) => x.verdict === 'no_telemetry').length
  const last = runs.value.find((x) => x.verdict)   // la liste est décroissante
  return { total: runs.value.length, covered, blind, last: last?.verdict || null }
})
const originRun = computed(() => runs.value.find((x) => x.isOrigin) || null)

// Le RUN d'origine peut être loin à droite (bande décroissante) : on l'y amène à la
// demande plutôt que d'ouvrir la bande ailleurs que sur le RUN courant.
const stripRef = ref(null)
function scrollToOrigin() {
  const el = stripRef.value?.querySelector('.rcell.origin')
  el?.scrollIntoView({ inline: 'center', block: 'nearest', behavior: 'smooth' })
}

async function copyRule() {
  try { await navigator.clipboard.writeText(r.value.regle || '') } catch { /* presse-papier indispo */ }
}
function downloadRule() {
  if (!hasRule.value) return
  const header = [r.value.regle_titre, r.value.reference].filter(Boolean).join(' — ')
  const body = header ? `# ${header}\n\n${r.value.regle}` : r.value.regle
  const blob = new Blob([body], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url; a.download = `${r.value.reference || 'regle'}.txt`; a.click()
  URL.revokeObjectURL(url)
}

onMounted(async () => {
  preloadOrgs(); preloadApps()
  try {
    const d = await api.get('/tickets-enriched')
    ctx.value = (d.items || []).find((x) => x.id === r.value.id) || {}
  } catch { ctx.value = {} }
  try { await loadRuns(ctx.value.audit_id, r.value.technique_attack) } catch { runs.value = [] }
  loading.value = false
})
</script>

<template>
  <DetailDrawer wide
                :title="r.regle_titre || t('views.tickets.drawer.no_rule')"
                :subtitle="[t('views.tickets.drawer.subtitle'), r.technique_attack].filter(Boolean).join(' · ')"
                @close="emit('close')">
    <template #actions>
      <button class="btn slim" @click="emit('edit', r)">{{ t('common.edit') }}</button>
    </template>

    <div class="badges">
      <span v-if="r.priorite" :class="['pill', 'pill-' + (PRIORITE_TONE[r.priorite] || 'gray')]">{{ r.priorite }}</span>
      <span v-if="r.statut" :class="['pill', 'pill-' + (STATUT_TICKET_TONE[r.statut] || 'gray')]">{{ enumLabel(r.statut) }}</span>
      <span class="pill pill-gray">{{ t('views.tickets.drawer.angle_mort') }}</span>
      <span v-if="age != null && r.statut !== 'clos'" class="pill pill-gray">{{ t('views.tickets.drawer.age', { n: age }) }}</span>
    </div>

    <!-- ── Carte d'identité (gabarit de la fiche Application) ───────────────── -->
    <section class="id-card">
      <div class="id-head">
        <div class="id-glyph">{{ initials }}</div>
        <div class="id-org">
          <div class="id-org-lbl"><span class="id-ico" v-html="META_ICONS.organisation"></span>{{ t('views.tickets.drawer.organisation') }}</div>
          <div class="id-org-name">{{ org || '—' }}</div>
          <div class="id-org-sub">{{ r.reference || '—' }}</div>
        </div>
      </div>

      <div class="id-grid">
        <div class="id-cell">
          <div class="id-lbl"><span class="id-ico" v-html="META_ICONS.audit"></span>{{ t('views.tickets.drawer.audit') }}</div>
          <div class="id-val">{{ ctx.audit_nom || '—' }}</div>
        </div>
        <div class="id-cell">
          <div class="id-lbl"><span class="id-ico" v-html="META_ICONS.exercice"></span>{{ t('views.tickets.drawer.exercice') }}</div>
          <div class="id-val">
            <RouterLink v-if="ctx.exercise_id" class="a" :to="{ path: '/exercices', query: { open: ctx.exercise_id } }">
              {{ ctx.exercise_nom || ctx.exercise_id }}
            </RouterLink>
            <span v-else>—</span>
          </div>
        </div>
        <div class="id-cell">
          <div class="id-lbl"><span class="id-ico" v-html="META_ICONS.run"></span>{{ t('views.tickets.drawer.run') }}</div>
          <div class="id-val">
            <span v-if="ctx.run_number != null" class="pill pill-violet">RUN {{ ctx.run_number }}</span>
            <span v-else>—</span>
          </div>
        </div>
        <div class="id-cell">
          <div class="id-lbl"><span class="id-ico" v-html="META_ICONS.verdict"></span>{{ t('views.tickets.drawer.verdict') }}</div>
          <div class="id-val">
            <span v-if="ctx.step_verdict" :class="['pill', 'pill-' + (VERDICT_TONE[ctx.step_verdict] || 'gray')]">{{ enumLabel(ctx.step_verdict) }}</span>
            <span v-else>—</span>
          </div>
        </div>
        <div class="id-cell">
          <div class="id-lbl"><span class="id-ico" v-html="META_ICONS.etape"></span>{{ t('views.tickets.drawer.etape') }}</div>
          <div class="id-val">
            <template v-if="ctx.step_titre || ctx.step_ordre != null">
              <span v-if="ctx.step_ordre != null" class="ord">#{{ ctx.step_ordre }}</span>{{ ctx.step_titre || '—' }}
            </template>
            <span v-else>—</span>
          </div>
        </div>
        <div class="id-cell">
          <div class="id-lbl"><span class="id-ico" v-html="META_ICONS.technique"></span>{{ t('views.tickets.drawer.technique') }}</div>
          <div class="id-val">
            <MitreRefs v-if="r.technique_attack" catalog="attack" :ids="r.technique_attack" variant="inline" />
            <span v-else>—</span>
          </div>
        </div>
        <div class="id-cell id-cell-wide">
          <div class="id-lbl"><span class="id-ico" v-html="META_ICONS.applications"></span>{{ t('views.tickets.drawer.applications') }}</div>
          <div class="id-val id-chips">
            <template v-if="apps.length"><span v-for="a in apps" :key="a" class="chip">{{ a }}</span></template>
            <span v-else>—</span>
          </div>
        </div>
      </div>
    </section>

    <!-- ── Chronologie ──────────────────────────────────────────────────────── -->
    <div class="sec-t">{{ t('views.tickets.drawer.chrono') }}</div>
    <div class="box rows">
      <div class="trow"><span class="tk">{{ t('views.tickets.drawer.gap_le') }}</span><span class="tv">{{ fmtDateTime(r.gap_decouvert_le) }}</span></div>
      <div class="trow"><span class="tk">{{ t('views.tickets.drawer.cree_le') }}</span><span class="tv">{{ fmtDateTime(r.created_at) }}</span></div>
      <div class="trow"><span class="tk">{{ t('views.tickets.drawer.maj_le') }}</span><span class="tv">{{ fmtDateTime(r.updated_at) }}</span></div>
      <div class="trow">
        <span class="tk">{{ t('views.tickets.drawer.valide') }}</span>
        <span class="tv">{{ r.valide_le ? fmtDateTime(r.valide_le) : t('views.tickets.drawer.valide_none') }}</span>
      </div>
    </div>

    <!-- ── Cette technique au fil des RUNs ──────────────────────────────────── -->
    <div class="sec-t">{{ t('views.tickets.drawer.runs') }}</div>
    <p v-if="loading" class="muted sm">{{ t('common.loading') }}</p>
    <p v-else-if="!runs.length" class="muted sm">{{ t('views.tickets.drawer.runs_none') }}</p>
    <template v-else>
      <!-- Bande à défilement horizontal : jamais de retour à la ligne, quel que soit
           le nombre de RUNs (le tiroir ne doit pas s'allonger indéfiniment). -->
      <div ref="stripRef" class="rstrip">
        <div v-for="c in runs" :key="c.id"
             :class="['rcell', 'v-' + (c.verdict || 'none'), { origin: c.isOrigin }]">
          <div class="rn">RUN {{ c.run_number }}<span v-if="c.isOrigin" class="ro"> · {{ t('views.tickets.drawer.origine') }}</span></div>
          <div class="rd">{{ fmtMonth(c.date) || '—' }}</div>
          <div class="rv">
            <span class="rbead"></span>{{ c.verdict ? enumLabel(c.verdict) : t('views.tickets.drawer.non_jouee') }}
          </div>
        </div>
      </div>
      <div class="rfoot">
        <span>{{ t('views.tickets.drawer.runs_resume', { n: runsSummary.total, couverte: runsSummary.covered, aveugle: runsSummary.blind }) }}<template v-if="runsSummary.last"> · {{ t('views.tickets.drawer.runs_last') }} {{ enumLabel(runsSummary.last) }}</template></span>
        <button v-if="originRun" type="button" class="rjump" @click="scrollToOrigin">
          {{ t('views.tickets.drawer.origine_run', { n: originRun.run_number }) }} →
        </button>
      </div>
    </template>

    <!-- ── Détection ────────────────────────────────────────────────────────── -->
    <div class="sec-t">{{ t('views.tickets.drawer.detection') }}</div>
    <div class="box">
      <MitreRefs v-if="mesures.length" catalog="d3fend" :ids="mesures" class="mesures" />
      <p class="desc">{{ r.description || '—' }}</p>
      <div class="rule-head">
        <span class="rule-lbl">{{ t('views.tickets.drawer.regle') }}</span>
        <span v-if="hasRule" class="rule-acts">
          <button class="icon-btn-sm" :title="t('common.copy')" :aria-label="t('common.copy')" @click="copyRule">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>
          </button>
          <button class="icon-btn-sm" :title="t('views.tickets.download')" :aria-label="t('views.tickets.download')" @click="downloadRule">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/><path d="M12 3v12"/><path d="m8 11 4 4 4-4"/></svg>
          </button>
        </span>
      </div>
      <pre v-if="hasRule" class="rule">{{ r.regle }}</pre>
      <p v-else class="muted sm">{{ t('views.tickets.drawer.regle_none') }}</p>
    </div>
  </DetailDrawer>
</template>

<style scoped>
.badges{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px}
.a{color:var(--violet-accent);text-decoration:none} .a:hover{text-decoration:underline}
.muted.sm{font-size:12px;color:var(--faint);margin:0 0 12px}
.sec-t{font-family:var(--font-eyebrow);text-transform:uppercase;letter-spacing:.05em;font-size:10.5px;
  color:var(--faint);font-weight:var(--eyebrow-weight);margin:16px 0 8px;padding-bottom:5px;border-bottom:1px solid var(--border-2)}
.box{border:1px solid var(--border);border-radius:var(--r-card);background:var(--surface-2);padding:12px 14px}
.chip{display:inline-flex;align-items:center;height:22px;padding:0 9px;line-height:1;white-space:nowrap;
  background:var(--surface-3);border:1px solid var(--border-2);border-radius:var(--r-pill);
  font-size:11.5px;margin:0 4px 4px 0}

/* Carte d'identité — même gabarit que la fiche Application (AppDrawer). */
.id-card{border:1px solid var(--border);border-radius:12px;overflow:hidden;margin-bottom:16px}
.id-head{display:flex;align-items:center;gap:12px;padding:14px 15px;background:var(--surface-2);border-bottom:1px solid var(--border-2)}
.id-glyph{width:42px;height:42px;flex:0 0 auto;border-radius:10px;background:var(--violet-soft);color:var(--violet-accent);
  display:flex;align-items:center;justify-content:center;font-family:var(--font-display);font-weight:600;font-size:15px}
.id-org{min-width:0}
.id-org-lbl{display:flex;align-items:center;gap:6px;font-family:var(--font-eyebrow);text-transform:uppercase;
  letter-spacing:.05em;font-size:10px;color:var(--faint);font-weight:var(--eyebrow-weight)}
.id-org-name{font-family:var(--font-display);font-size:15px;font-weight:600;color:var(--heading);margin-top:1px;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
/* La référence est longue et significative caractère par caractère : chasse fixe, et on
   la coupe plutôt que de l'élider — le suffixe porte l'application et la technique. */
.id-org-sub{font-family:var(--font-data);font-size:11.5px;color:var(--muted);margin-top:2px;overflow-wrap:anywhere}
.id-grid{display:grid;grid-template-columns:1fr 1fr;gap:1px;background:var(--border-2)}
.id-cell{background:var(--surface);padding:11px 15px;min-width:0}
.id-cell-wide{grid-column:1 / -1}
.id-lbl{display:flex;align-items:center;gap:6px;font-family:var(--font-eyebrow);text-transform:uppercase;
  letter-spacing:.04em;font-size:10px;color:var(--faint);font-weight:var(--eyebrow-weight)}
.id-val{font-size:13px;color:var(--text);margin-top:4px;overflow:hidden;text-overflow:ellipsis}
.id-val.id-chips{display:flex;flex-wrap:wrap;overflow:visible;margin-top:6px}
.id-ico{display:inline-flex;width:13px;height:13px;color:var(--faint)}
.id-ico :deep(svg){width:100%;height:100%;display:block}
.ord{font-family:var(--font-data);color:var(--faint);margin-right:6px}

/* Chronologie */
.rows{display:flex;flex-direction:column}
.trow{display:flex;align-items:baseline;justify-content:space-between;gap:12px;padding:5px 0;font-size:12.5px}
.trow + .trow{border-top:1px solid var(--border-2)}
.tk{color:var(--muted)}
.tv{font-family:var(--font-data);font-size:12px;color:var(--text);text-align:right}

/* Bande RUN — gabarit .tstrip/.tcell (AppDrawer, CockpitView) : une seule rangée,
   défilement horizontal quand les RUNs s'accumulent. */
.rstrip{display:flex;gap:6px;overflow-x:auto;padding:2px 0 8px}
.rcell{flex:1;min-width:112px;border:1px solid var(--border-2);border-top:3px solid var(--border-2);
  border-radius:var(--r-mini);padding:8px 9px;background:var(--surface)}
.rcell.origin{border-color:var(--c-violet-bd);border-top-color:var(--c-violet-bd);background:var(--c-violet-bg)}
.rn{font-family:var(--font-data);font-size:11px;font-weight:600;color:var(--heading);white-space:nowrap}
.ro{color:var(--c-violet-tx);font-weight:400}
.rd{font-size:10px;color:var(--faint);margin-top:1px}
.rv{display:flex;align-items:center;gap:5px;font-size:11px;color:var(--muted);margin-top:6px;white-space:nowrap}
.rbead{width:7px;height:7px;border-radius:50%;background:var(--border-2);flex:0 0 auto}
/* Le filet supérieur porte le verdict, comme .tcell.t-detected/.t-partial/.t-gap. */
.rcell.v-prevented,.rcell.v-alerted{border-top-color:var(--green)}
.rcell.v-prevented .rbead,.rcell.v-alerted .rbead{background:var(--green)}
.rcell.v-prevented .rv,.rcell.v-alerted .rv{color:var(--c-green-tx)}
.rcell.v-logged{border-top-color:var(--amber)}
.rcell.v-logged .rbead{background:var(--amber)}
.rcell.v-logged .rv{color:var(--c-amber-tx)}
.rcell.v-no_telemetry{border-top-color:var(--red)}
.rcell.v-no_telemetry .rbead{background:var(--red)}
.rcell.v-no_telemetry .rv{color:var(--c-red-tx)}
/* Le liseré violet du RUN d'origine prime sur celui du verdict (déclaré après). */
.rcell.origin{border-top-color:var(--violet)}
.rfoot{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
  font-size:11px;color:var(--faint);margin-top:2px}
.rjump{border:1px solid var(--c-violet-bd);background:transparent;color:var(--c-violet-tx);
  border-radius:var(--r-pill);padding:2px 9px;font-size:11px;cursor:pointer}
.rjump:hover{background:var(--c-violet-bg)}

/* Détection */
.mesures{margin-bottom:12px}
.desc{font-size:12.5px;line-height:1.6;color:var(--text);margin:0}
.rule-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:12px}
.rule-lbl{font-family:var(--font-eyebrow);text-transform:uppercase;letter-spacing:.04em;font-size:10px;
  color:var(--faint);font-weight:var(--eyebrow-weight)}
.rule-acts{display:flex;gap:6px}
.rule{margin:6px 0 0;background:var(--field);border:1px solid var(--border-field);border-radius:var(--r-mini);
  padding:10px;font-family:var(--font-data);font-size:11.5px;line-height:1.55;color:var(--text);
  white-space:pre-wrap;overflow-wrap:anywhere}
@media (max-width:820px){ .id-grid{grid-template-columns:1fr} }
</style>
