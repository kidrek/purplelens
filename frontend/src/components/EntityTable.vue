<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { api, ApiError } from '../api/client'
import { useI18n } from 'vue-i18n'
import { useLabels } from '../composables/useLabels'
import { fieldsFor } from '../fields'
import EntityForm from './EntityForm.vue'
import EntityDrawer from './EntityDrawer.vue'
import { useUiStore } from '../stores/ui'
import { useAuthStore } from '../stores/auth'
import { useClientScope } from '../composables/useClientScope'
import { useOrgNames } from '../composables/useOrgNames'
import { useAppNames } from '../composables/useAppNames'
import { useTableSort } from '../composables/useTableSort'

// Table générique éditable : liste /{entity} et permet créer / éditer / supprimer
// via un formulaire piloté par le schéma (fields.js). Le serveur a déjà filtré les
// lignes (RLS + cloisonnement) ; toute action est revérifiée côté serveur.
const props = defineProps({
  entity: { type: String, required: true },
  columns: { type: Array, required: true },     // [{ key, label, pill?, tlp?, sub?, sortBy? }]
  editable: { type: Boolean, default: true },   // false => lecture seule (ex. hors droits)
  allowCreate: { type: Boolean, default: true }, // false => pas de bouton « + Nouveau » (édition/suppr. conservées)
  title: { type: String, default: '' },
  // Titres complets du formulaire quand la concaténation « Nouveau/Modifier + title »
  // ne s'accorde pas (ex. « Nouvelle personne »). À défaut, comportement historique.
  createTitle: { type: String, default: '' },
  editTitle: { type: String, default: '' },
  // Ancrage contextuel : id de la ligne dont le tiroir de lecture doit s'ouvrir dès que
  // la liste est chargée (lien profond `?open=<id>` venant d'une autre vue ou d'une
  // ancienne URL de page de détail). null => aucun tiroir ouvert au montage.
  openId: { type: String, default: null },
  // Actions personnalisées par ligne : [{ label, fn }] où fn(row) est appelé au clic.
  extraActions: { type: Array, default: () => [] },
  // Drawer sur mesure : composant recevant :record et émettant @close. À défaut,
  // le tiroir générique (EntityDrawer) rend les champs du schéma.
  drawer: { type: [Object, Function], default: null },
  // Style des actions de ligne : 'text' (défaut, boutons libellés) ou 'icon'
  // (boutons-icône crayon/corbeille, sans bouton « Détail » — le clic sur la ligne
  // ouvre déjà le tiroir de lecture).
  actionVariant: { type: String, default: 'text' },
  // Prédicat de filtrage client-side supplémentaire : (row) => boolean. Appliqué
  // après le périmètre client actif. null => aucun filtre additionnel.
  filterFn: { type: Function, default: null },
  // false => masque la toolbar interne (+ Nouveau / Rafraîchir) : le parent rend ces
  // actions ailleurs et pilote via les méthodes exposées (openCreate / load).
  showToolbar: { type: Boolean, default: true },
  // Colonne portant le périmètre client de l'entité, envoyée en filtre à l'API :
  // `organisation_id` pour les ressources, `id` pour les organisations elles-mêmes.
  // Ignoré côté serveur pour les entités globales (scénarios, corpus), qui ne la
  // déclarent pas dans leur liste blanche `filterable`.
  clientField: { type: String, default: 'client_id' },
})

// Émis après une mutation réussie (création / édition / suppression) une fois le tableau
// rechargé. Permet au parent de rafraîchir une section connexe (ex. KPI) découplée du
// tableau. Émis uniquement sur mutation, jamais au montage, pour éviter un double-fetch.
const emit = defineEmits(['changed'])

const { t, te, locale } = useI18n()
const { fieldLabel, enumLabel } = useLabels()
const ui = useUiStore()
const auth = useAuthStore()
const scope = useClientScope()
// Résolution organisation_id -> nom pour les colonnes marquées { org: true }.
const { preload: preloadOrgs, orgName } = useOrgNames()
// Résolution application_id -> nom pour les colonnes marquées { apps: true } (uuid[]).
const { preload: preloadApps, appName } = useAppNames()
// Une colonne peut forcer l'en-tête via une clé i18n `th` (ex. « Organisation » pour
// client_id, dont fields.client_id vaut « Client »). Repli sur fieldLabel sinon.
function colHeader(c) {
  if (c.th && te(c.th)) return t(c.th)
  return fieldLabel({ key: c.key, label: c.label })
}
// Formatage d'une valeur de date en JJ/MM/AAAA (colonnes { date: true }). Repli sur la
// chaîne brute si non parsable, pour ne jamais masquer une donnée.
function fmtDateCell(v) {
  if (!v) return '—'
  const s = String(v).slice(0, 10)
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s)
  return m ? `${m[3]}/${m[2]}/${m[1]}` : s
}
// Formatage horodatage (colonnes { datetime: true }) : date + heure + fuseau local
// (ex. « 24/07/2026 14:32 (UTC+2) »), pour tracer précisément une création.
function fmtDateTimeCell(v) {
  if (!v) return '—'
  const d = new Date(v)
  if (Number.isNaN(d.getTime())) return String(v)
  const loc = locale.value === 'en' ? 'en-GB' : 'fr-FR'
  const date = d.toLocaleDateString(loc, { day: '2-digit', month: '2-digit', year: 'numeric' })
  const time = d.toLocaleTimeString(loc, { hour: '2-digit', minute: '2-digit' })
  const off = -d.getTimezoneOffset() / 60
  const tz = `UTC${off >= 0 ? '+' : ''}${off}`
  return `${date} ${time} (${tz})`
}
// Valeur d'affichage : une colonne peut fournir un accesseur `get(row)` (colonne dérivée
// d'une autre entité) et/ou un `format(rawValue)`.
// Valeur qui décide du rendu en pastille. Une colonne ENTIÈREMENT dérivée (clé absente
// de la ligne, ex. le RUN d'un ticket résolu depuis son étape source) n'a pas de valeur
// brute : sans ce repli sur `get`, la condition `!= null` échouait et la pastille était
// rendue en texte nu.
function cellPill(c, r) { return c.get ? c.get(r) : r[c.key] }
function cellText(c, r) {
  const raw = r[c.key]
  if (c.format) return c.format(raw)
  if (c.get) { const g = c.get(r); return g == null || g === '' ? '—' : g }
  return raw != null ? enumLabel(raw) : '—'
}
// Taille de page demandée à l'API (maximum accepté : le tri et les filtres sont
// client-side, ils doivent voir toutes les lignes).
const PAGE = 500

const hasAppsCol = computed(() => props.columns.some((c) => c.apps))
const rows = ref([])
const total = ref(0)      // total serveur : sert à signaler une liste tronquée
const truncated = computed(() => total.value > rows.value.length)
const loading = ref(true)

// --- Tri par en-têtes cliquables (préférence mémorisée par entité). ---
const { sortKey, sortDir, toggleSort, ariaSort, applySort } = useTableSort(
  computed(() => props.entity),
  () => props.columns.map((c) => c.key),
  locale,
)
// Une colonne peut se retirer du tri via { sortable: false }.
const isSortable = (c) => c.sortable !== false
// Valeur de tri d'une colonne : les dates se comparent sur l'horodatage brut (le texte
// affiché JJ/MM/AAAA trierait par jour), les identifiants résolus (organisation,
// application) et les colonnes dérivées sur le libellé effectivement affiché.
function sortValue(c, r) {
  // `sortBy` prime : une colonne dérivée dont le texte affiché ne se trie pas
  // correctement (« RUN 12 » avant « RUN 3 » en lexicographique) fournit la valeur de
  // comparaison, ici numérique.
  if (c.sortBy) return c.sortBy(r)
  if (c.date || c.datetime) { const t = new Date(r[c.key]).getTime(); return Number.isNaN(t) ? null : t }
  if (c.org) return r[c.key] ? orgName(r[c.key]) : null
  if (c.apps) return Array.isArray(r[c.key]) && r[c.key].length ? appName(r[c.key][0]) : null
  if (c.tlp) return r[c.key]
  const raw = r[c.key]
  if (typeof raw === 'number' || typeof raw === 'boolean') return raw
  return cellText(c, r)
}
const detailRow = ref(null) // enregistrement affiché dans le tiroir de détail
// Édition lancée DEPUIS un drawer : porte l'id à rouvrir dans le drawer après sauvegarde
// (sinon null → retour à la liste, comme pour l'édition via les boutons de ligne).
const reopenAfterSave = ref(null)

// Sous-titre du drawer : le titre de l'entité (ex. « audit »).
const drawerSubtitle = computed(() => props.title || props.entity)
// Titre : un champ humain de l'enregistrement s'il existe, sinon un libellé générique.
function drawerTitle(r) {
  return r?.nom || r?.titre || r?.code || r?.reference || `${props.title || 'Détail'}`
}

// Le périmètre client n'est PAS refiltré ici : il est appliqué côté serveur par load()
// (cf. `clientField`). Filtrer une seconde fois en mémoire masquerait le fait que la
// pagination, le total et les lignes exposées au parent portent déjà sur le périmètre.
const visibleRows = computed(() => {
  let out = rows.value
  if (props.filterFn) out = out.filter((r) => props.filterFn(r))
  // Tri appliqué en dernier, sur une copie : sans colonne active, l'ordre serveur
  // (tri par défaut du registre) est conservé tel quel.
  const col = props.columns.find((c) => c.key === sortKey.value)
  return col ? applySort(out, (r) => sortValue(col, r)) : out
})
const error = ref(null)
const formOpen = ref(false)
const editing = ref(null) // record en cours d'édition, ou null pour création

const fields = computed(() => fieldsFor(props.entity))
const canEdit = computed(() => props.editable && fields.value.length > 0)

async function load() {
  loading.value = true
  error.value = null
  try {
    // Liste chargée en entier (500 = maximum accepté par l'API) : le tri par en-tête,
    // les filtres des vues et leurs KPI portent alors sur l'ensemble des lignes et non
    // sur une première page arbitraire. Au-delà, la troncature est signalée.
    // Le périmètre client est envoyé au serveur (et non appliqué après coup) : sinon la
    // page de 500 lignes serait prélevée hors périmètre puis élaguée, et une entité
    // volumineuse n'aurait montré qu'une fraction arbitraire du client sélectionné.
    const params = scope.appendTo(new URLSearchParams({ limit: PAGE }), props.clientField)
    const data = await api.list(props.entity, `?${params}`)
    rows.value = Array.isArray(data) ? data : (data?.items ?? [])
    total.value = Array.isArray(data) ? data.length : (data?.total ?? rows.value.length)
  } catch (e) {
    error.value = e instanceof ApiError && e.status === 403
      ? t('common.forbidden') : (e.message || 'Erreur')
    rows.value = []
    total.value = 0
  } finally {
    loading.value = false
  }
  openPending()
}

// Ouverture différée du tiroir ancré par `openId` : la ligne visée n'existe qu'une fois
// la liste chargée. Silencieux si l'id est inconnu ou hors périmètre (le serveur a déjà
// filtré) : la liste reste affichée, sans erreur. Consommée UNE seule fois — sinon chaque
// rechargement (création, édition, suppression) rouvrirait le tiroir du lien d'origine.
let openConsumed = false
function openPending() {
  if (!props.openId || openConsumed) return
  const row = rows.value.find((r) => r.id === props.openId)
  if (row) { detailRow.value = row; openConsumed = true }
}
watch(() => props.openId, () => { openConsumed = false; if (!loading.value) openPending() })

// Changement de périmètre client : la liste est refiltrée côté serveur.
watch(scope.ids, load)

// Par défaut, aucune réouverture de drawer : seul le handler @edit d'un drawer réarme le
// drapeau APRÈS avoir appelé openEdit (les boutons de ligne passent aussi par openEdit).
function openCreate() { editing.value = null; formOpen.value = true; reopenAfterSave.value = null }
function openEdit(row) { editing.value = row; formOpen.value = true; reopenAfterSave.value = null }
// Ouvre le tiroir de lecture sur une ligne (identique au clic sur la ligne) : permet à
// un parent d'exposer une action « Voir » dédiée qui ouvre le même tiroir interne.
function openDetail(row) { detailRow.value = row }

async function onSaved() {
  const wasCreate = editing.value === null
  formOpen.value = false
  editing.value = null
  // Création d'une organisation par un rôle scopé : le serveur vient d'élargir le
  // client_scope du créateur (app_user.client_scope). On rafraîchit la session pour
  // émettre un nouveau token portant ce scope à jour — la nouvelle organisation
  // devient visible sans reconnexion. Non bloquant : à défaut, elle apparaîtra à la
  // prochaine connexion.
  if (wasCreate && props.entity === 'organisations') {
    try {
      await api.refresh()
      await auth.fetchMe()
      // La nouvelle org est désormais dans le scope : recharger la liste des clients
      // pour qu'elle apparaisse tout de suite dans le sélecteur et les autocomplétions.
      await ui.loadClients()
    } catch { /* silencieux : le scope se mettra à jour au prochain login */ }
  }
  await load()
  emit('changed')
  // Édition lancée depuis un drawer : rouvrir ce drawer sur l'enregistrement rechargé
  // (détruit puis remonté → son onMounted refait api.get et affiche les données à jour).
  // Repli gracieux sur la liste si l'id n'est plus présent (ex. sorti du périmètre).
  if (reopenAfterSave.value) {
    const id = reopenAfterSave.value
    reopenAfterSave.value = null
    detailRow.value = rows.value.find((r) => r.id === id) || null
  }
}

async function remove(row) {
  const label = row.nom || row.titre || row.code || row.id
  if (!window.confirm(`Supprimer « ${label} » ? Cette action est journalisée.`)) return
  try {
    await api.remove(props.entity, row.id)
    await load()
    emit('changed')
  } catch (e) {
    error.value = e instanceof ApiError && e.status === 403 ? t('common.forbidden') : e.message
  }
}

onMounted(() => { load(); preloadOrgs(); if (hasAppsCol.value) preloadApps() })
// `rows` exposé : permet au parent de dériver options de filtres et KPI des lignes
// déjà chargées (calcul client-side), sans second appel API.
defineExpose({ load, openCreate, openDetail, rows })
</script>

<template>
  <div>
    <div v-if="showToolbar" class="toolbar">
      <button v-if="canEdit && allowCreate" class="btn btn-primary" @click="openCreate">+ {{ t('common.new') }}</button>
      <button class="btn" @click="load">{{ t('common.refresh') }}</button>
    </div>

    <!-- Emplacement optionnel pour un panneau de filtres propre à la vue. -->
    <slot name="filters" />

    <p v-if="loading" class="muted">{{ t('common.loading') }}</p>
    <p v-else-if="error" class="err">{{ error }}</p>
    <!-- « Aucune donnée » se juge sur les lignes VISIBLES : un filtre de vue qui ne
         laisse rien passer affichait jusqu'ici un tableau vide sans un mot. -->
    <p v-else-if="visibleRows.length === 0" class="muted">{{ t('common.empty') }}</p>
    <table v-else>
      <thead>
        <tr>
          <th v-for="c in columns" :key="c.key"
              :class="{ 'col-center': c.center, 'th-sort': isSortable(c) }"
              :aria-sort="isSortable(c) ? ariaSort(c.key) : undefined"
              :title="isSortable(c) ? t('common.sort_hint') : undefined"
              @click="isSortable(c) && toggleSort(c.key)">
            {{ colHeader(c) }}<span v-if="sortKey === c.key" class="sort-ind">{{ sortDir === 'asc' ? '▲' : '▼' }}</span>
          </th>
          <th class="actions-col"></th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="(r, i) in visibleRows" :key="r.id || i" class="row-clickable" @click="detailRow = r">
          <td v-for="(c, ci) in columns" :key="c.key" :class="{ 'cell-link': ci === 0, 'col-upper': c.upper, 'col-center': c.center }">
            <span v-if="c.pill && cellPill(c, r) != null" :class="['pill', 'pill-' + (c.pill(cellPill(c, r)) || 'gray')]">{{ cellText(c, r) }}</span>
            <span v-else-if="c.tlp && r[c.key]" :class="['tlp', 'tlp-' + r[c.key]]">{{ r[c.key] }}</span>
            <template v-else-if="c.org">{{ r[c.key] ? orgName(r[c.key]) : '—' }}</template>
            <template v-else-if="c.apps">
              <template v-if="Array.isArray(r[c.key]) && r[c.key].length">
                {{ appName(r[c.key][0]) }}<span v-if="r[c.key].length > 1" class="plusn">+{{ r[c.key].length - 1 }}</span>
              </template>
              <template v-else>—</template>
            </template>
            <template v-else-if="c.datetime">{{ fmtDateTimeCell(r[c.key]) }}</template>
            <template v-else-if="c.date">{{ fmtDateCell(r[c.key]) }}</template>
            <template v-else>{{ cellText(c, r) }}</template>
            <span v-if="c.badge && c.badge(r)" class="plusn">{{ c.badge(r) }}</span>
            <!-- Seconde ligne discrète : contexte qui ne mérite pas sa propre colonne
                 (technique d'un ticket sous son intitulé de règle, référence d'un
                 exercice sous son nom). Purement décoratif — le tri reste sur la
                 valeur principale. -->
            <div v-if="c.sub && c.sub(r)" class="cell-sub">{{ c.sub(r) }}</div>
          </td>
          <!-- Variant boutons-icône : actions extra (icône `export` ou libellé), édition, suppression
               (le clic sur la ligne ouvre le tiroir). -->
          <td v-if="actionVariant === 'icon'" class="actions" @click.stop>
            <button v-for="a in extraActions" :key="a.label" class="icon-btn-sm" :title="a.label" :aria-label="a.label" @click="a.fn(r)">
              <svg v-if="a.icon === 'export'" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/><path d="M12 3v12"/><path d="m8 7 4-4 4 4"/></svg>
              <svg v-else-if="a.icon === 'download'" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/><path d="M12 3v12"/><path d="m8 11 4 4 4-4"/></svg>
              <svg v-else-if="a.icon === 'view'" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
              <span v-else class="xa-label">{{ a.label }}</span>
            </button>
            <button v-if="canEdit" class="icon-btn-sm" :title="t('common.edit')" @click="openEdit(r)">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
            </button>
            <button v-if="canEdit" class="icon-btn-sm danger" :title="t('common.delete')" @click="remove(r)">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>
            </button>
          </td>
          <td v-else class="actions" @click.stop>
            <button v-if="!drawer" class="btn slim" @click="detailRow = r">{{ t('common.detail') }}</button>
            <button v-for="a in extraActions" :key="a.label" class="btn slim" @click="a.fn(r)">{{ a.label }}</button>
            <button v-if="canEdit && !drawer" class="btn slim" @click="openEdit(r)">{{ t('common.edit') }}</button>
            <button v-if="canEdit" class="btn slim danger" @click="remove(r)">{{ t('common.delete') }}</button>
          </td>
        </tr>
      </tbody>
    </table>

    <p v-if="truncated" class="truncated">{{ t('common.truncated', { shown: rows.length, total }) }}</p>

    <EntityForm
      v-if="formOpen"
      :entity="entity"
      :fields="fields"
      :record="editing"
      :title="editing ? (editTitle || 'Modifier ' + (title || entity)) : (createTitle || 'Nouveau ' + (title || entity))"
      @saved="onSaved"
      @close="() => { formOpen = false; reopenAfterSave = null }"
    />
    <component
      v-if="detailRow && drawer"
      :is="drawer"
      :record="detailRow"
      @edit="(r) => { const row = r || detailRow; detailRow = null; openEdit(row); reopenAfterSave = row?.id }"
      @saved="() => { detailRow = null; load() }"
      @close="detailRow = null"
    />
    <EntityDrawer
      v-else-if="detailRow"
      :record="detailRow"
      :fields="fields"
      :title="drawerTitle(detailRow)"
      :subtitle="drawerSubtitle"
      :can-edit="canEdit"
      @edit="(r) => { detailRow = null; openEdit(r); reopenAfterSave = r?.id }"
      @close="detailRow = null"
    />
  </div>
</template>

<style scoped>
/* Les primitives de tableau (.actions, .actions-col, .th-sort, .sort-ind, .cell-link,
   .col-*, .plusn, .row-clickable, .icon-btn-sm) vivent dans styles/base.css : elles
   étaient dupliquées à l'identique ici et dans trois vues. Ne restent ici que les
   règles propres à ce composant. */
.toolbar{display:flex;justify-content:flex-end;gap:8px;margin-bottom:10px}
.cell-sub{font-family:var(--font-data);font-size:10.5px;color:var(--faint);margin-top:2px;line-height:1.3}
.truncated{margin:10px 0 0;font-size:12px;color:var(--faint)}
.slim{padding:4px 9px;font-size:12px}
.danger{color:var(--red);border-color:var(--c-red-bd)}
</style>
