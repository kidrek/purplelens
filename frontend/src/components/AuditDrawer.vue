<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { api, ApiError } from '../api/client'
import DetailDrawer from './DetailDrawer.vue'
import CompanionPanel from './CompanionPanel.vue'
import EngagementForm from './EngagementForm.vue'
import EntityForm from './EntityForm.vue'
import AttckTtpMatrix from './AttckTtpMatrix.vue'
import MitreRefs from './MitreRefs.vue'
import FactCard from './FactCard.vue'
import FactCell from './FactCell.vue'
import { ENTITY_FIELDS } from '../fields'
import { useRefNames } from '../composables/useRefNames'
import { useD3fendSources } from '../composables/useD3fendSources'
import { useLabels } from '../composables/useLabels'
import { provideDrawerPair } from '../composables/useDrawerPair'
import { CATEGORIE_AUDIT_TONE, PRIORITE_TONE } from '../tones'
import { icons } from '../icons'

// Drawer d'audit consolidé (maquette phase 4.5, drawer « auditView ») : l'analyste
// consulte TOUT l'audit sans quitter la liste — KPI, faits, bloc engagement, jalons
// PTES, actions de test, exercices rattachés, livrables. Lecture seule : les
// écritures se font sur la fiche (« Ouvrir ») ou via les formulaires dédiés.
// Le serveur reste l'autorité : chaque appel de chargement repasse par can() + RLS,
// et un 403 sur une sous-ressource masque simplement le panneau correspondant.
// Tiroir bi-rôle (même contrat que RessourceDrawer) :
//   - HÔTE sur /audits — il ouvre ses propres compagnons à gauche ;
//   - COMPAGNON quand on l'ouvre depuis une organisation ou une vulnérabilité (`readonly`)
//     — plus de commandes de mutation, et ses liens remontent à l'hôte, qui le remplace.
const props = defineProps({
  record: { type: Object, required: true },
  readonly: { type: Boolean, default: false },
})
const emit = defineEmits(['close', 'edit', 'open-entity'])

// Doit être appelé pendant le setup, avant celui des DetailDrawer descendants — mais
// SEULEMENT en hôte. En compagnon, un registre local nous ferait nous enregistrer à
// l'index 0 : on se superposerait au tiroir hôte au lieu de se placer à sa gauche.
if (!props.readonly) provideDrawerPair()

// Panneau compagnon ouvert à gauche. En compagnon on ne tient pas d'état local : on
// demande à l'hôte de nous remplacer (cf. CompanionPanel pour la forme d'enregistrement
// attendue par chaque `kind` — id seul pour audit/vuln, objet complet pour les autres).
const companion = ref(null)
function openCompanion(kind, record) {
  if (props.readonly) emit('open-entity', { kind, record })
  else companion.value = { kind, record }
}

const { enumLabel } = useLabels()
const { preload, refLabel } = useRefNames()
const { suggestions: d3fend, sources: d3fendSources, load: loadD3fend } = useD3fendSources()

const PTES_ORDER = [
  'pre-engagement', 'reconnaissance', 'threat-modeling', 'vulnerability-analysis',
  'exploitation', 'post-exploitation', 'reporting',
]
const DELIVERABLE_LABELS = {
  engagement: "Lettre d'engagement", nda: 'NDA', rapport: 'Rapport PTES', exercice: "Rapport d'exercice",
}

const audit = ref(props.record)
const actions = ref([])
const milestones = ref([])
const exercices = ref([])
const vulns = ref([])
const deliverables = ref([])
const scenario = ref(null) // scénario CTI rattaché (pour ses TTP)
const names = ref({ orgs: {}, apps: {}, ressources: {}, scenarios: {} })
// Enregistrements COMPLETS des entités liées, conservés en plus des maps `names`.
// `AppDrawer` et `RessourceDrawer` ne rechargent pas leur cible par id : ouverts en
// compagnon, il leur faut l'objet entier, qu'un simple `id -> nom` ne peut pas fournir.
const records = ref({ apps: {}, ressources: {} })
const loading = ref(true)

const unwrap = (d) => (Array.isArray(d) ? d : (d?.items ?? []))
const safeList = (entity, q = '') => api.list(entity, q).then(unwrap).catch(() => [])
const toMap = (list) => Object.fromEntries(list.map((o) => [o.id, o.nom || o.titre || o.id]))
const byId = (list) => Object.fromEntries(list.map((o) => [o.id, o]))

async function loadAll() {
  loading.value = true
  const id = props.record.id
  try {
    // Enregistrement rechargé (la ligne de liste peut être partielle/stale).
    const [full, acts, miles, exos, vulnz, delivs, orgs, apps, ress, scens] = await Promise.all([
      api.get(`/audits/${id}`).catch(() => props.record),
      safeList('audit_actions', `?audit_id=${id}`),
      safeList('audit_milestones', `?audit_id=${id}`),
      safeList('exercices', `?audit_id=${id}`),
      safeList('vulnerabilities', `?audit_id=${id}`),
      safeList('deliverables', `?audit_id=${id}`),
      safeList('organisations'),
      safeList('applications'),
      safeList('ressources'),
      safeList('scenarios'),
    ])
    audit.value = full
    actions.value = acts
    milestones.value = miles
    exercices.value = exos
    vulns.value = vulnz
    deliverables.value = delivs
    names.value = { orgs: toMap(orgs), apps: toMap(apps), ressources: toMap(ress), scenarios: toMap(scens) }
    records.value = { apps: byId(apps), ressources: byId(ress) }
    // Scénario CTI rattaché → ses techniques ATT&CK (TTP) affichées dans le drawer.
    if (full.scenario_id) {
      scenario.value = await api.get(`/scenarios/${full.scenario_id}`).catch(() => null)
    }
  } finally {
    loading.value = false
  }
}
onMounted(() => { loadAll(); preload(['attack']) })

const nameOf = (kind, id) => names.value[kind][id] || id || '—'

// ── Carte d'identité (panneau « Faits ») ────────────────────────────────────
// Icônes des libellés — gabarit DA (viewBox 24, currentColor, stroke 1.7), rendues en v-html.
const FACT_ICONS = {
  client: icons.building,
  environnement: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="3" y="4" width="18" height="7" rx="1.6"/><rect x="3" y="13" width="18" height="7" rx="1.6"/><path d="M7 7.5h.01M7 16.5h.01"/></svg>',
  priorite: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M5 21V4M5 4h11l-2 3.5L16 11H5"/></svg>',
  fenetre: icons.clock,
  scenario: icons.target,
  applications: icons.app,
  auditeurs: icons.users,
  notes: icons.doc,
}

// Initiales du client pour le glyphe : 2 premières lettres significatives (même règle que
// la carte d'application), repli sur « ? » tant que la liste des organisations n'est pas là.
const clientInitials = computed(() => {
  const src = String(nameOf('orgs', audit.value?.client_id) || '').trim()
  if (!src || src === audit.value?.client_id) return '?'
  const words = src.split(/\s+/).filter(Boolean)
  return (words.length >= 2 ? words[0][0] + words[1][0] : src.slice(0, 2)).toUpperCase()
})

// Fenêtre de test. Un audit sans date de fin est EN COURS, pas « sans date » : afficher
// « — » des deux côtés (comportement précédent) laissait croire à une saisie manquante.
const fenetre = computed(() => {
  const a = audit.value || {}
  return { debut: a.date_debut || '—', fin: a.date_fin || null, ouverte: !!a.date_debut && !a.date_fin }
})

// Auditeurs et applications, chacun accompagné de son enregistrement complet quand on l'a.
// `rec` peut être null : les listes de résolution sont paginées côté serveur (50 par défaut,
// cf. api/routes/entities.py) et le cloisonnement RLS peut masquer une entrée. Sans `rec`,
// la puce reste inerte — la rendre cliquable ouvrirait un tiroir vide, ce qui est pire que
// pas de lien du tout. L'affichage, lui, dégrade comme avant (repli sur l'id).
const linked = (ids, kind) => (ids || []).map((id) => {
  const rec = records.value[kind][id] || null
  return { id, nom: rec?.nom || nameOf(kind, id), rec }
})
const auditeurs = computed(() => linked(audit.value?.auditeurs, 'ressources'))
const applications = computed(() => linked(audit.value?.applications, 'apps'))

// Initiales d'une personne pour la pastille d'un chip auditeur.
const personInitials = (nom) => {
  const words = String(nom || '?').trim().split(/\s+/).filter(Boolean)
  return (words.length >= 2 ? words[0][0] + words[1][0] : String(nom || '?').slice(0, 2)).toUpperCase()
}

// ── KPI (mêmes définitions que la maquette) ─────────────────────────────────
const jalonsByPhase = computed(() => {
  const map = {}
  for (const m of milestones.value) map[m.ptes_phase] = m
  return PTES_ORDER.map((phase) => ({ phase, jalon: map[phase] || null }))
})
const doneMilestones = computed(() => milestones.value.filter((m) => m.statut === 'termine' || m.statut === 'atteint').length)
// Avancement sur la méthodologie PTES complète : dénominateur = les 7 phases fixes
// (PTES_ORDER), pas le nombre de jalons créés. Une phase non planifiée / non atteinte
// compte comme non faite, cohérent avec la bande « Phases PTES » qui affiche les 7.
const ptesPct = computed(() => Math.round((doneMilestones.value / PTES_ORDER.length) * 100))
// Vulnérabilités rattachées à l'audit — exactement le nombre que le panneau
// « Vulnérabilités » affiche. Ce KPI comptait auparavant les `vulnerabilite_id` portés par les
// actions de test : une relation que rien n'alimentait (aucun champ de saisie, aucun seed), si
// bien qu'il affichait 0 sur tous les audits à côté d'un panneau qui en listait trois.
const vulnsLinked = computed(() => vulns.value.length)
// Sous-ensemble effectivement DÉMONTRÉ par une action de test : pour un rapport PTES,
// « nous l'avons démontrée » n'est pas « elle était déjà connue ».
const vulnsViaActions = computed(() => vulns.value.filter((v) => v.audit_action_id).length)

const eng = computed(() => audit.value?.engagement || null)
const engHas = (k) => Array.isArray(eng.value?.[k]) ? eng.value[k].length > 0 : !!eng.value?.[k]

// Techniques ATT&CK de la matrice = techniques distinctes des actions de test réellement
// présentes sur l'audit. On ne se base plus sur scenario.techniques (champ stocké,
// dédoublonné et jamais recalculé à la lecture, donc parfois en retard sur les actions).
const matrixTechniques = computed(() => {
  const out = []
  for (const a of actions.value) {
    const t = a.technique_attack
    if (t && !out.includes(t)) out.push(t)
  }
  return out
})

// ── Contre-mesures D3FEND ───────────────────────────────────────────────────
// Volontairement DISTINCT de matrixTechniques, qui ne connaît que les actions de test :
// la matrice ATT&CK documente ce qui a été *joué*, alors qu'une contre-mesure se justifie
// aussi par une technique prévue au scénario ou constatée sur une vulnérabilité. Deux
// audits de la démo n'ont d'ailleurs aucune action de test mais une vulnérabilité qui
// mappe sur T1190 — sans l'union, leur panneau serait vide à tort. Ne pas fusionner les
// deux listes.
const ttpOrigins = computed(() => {
  const map = {}
  const add = (t, origin) => {
    if (!t) return
    if (!map[t]) map[t] = []
    if (!map[t].includes(origin)) map[t].push(origin)
  }
  for (const a of actions.value) add(a.technique_attack, 'action')
  for (const t of (scenario.value?.techniques || [])) add(t, 'scenario')
  for (const v of vulns.value) for (const t of (v.techniques || [])) add(t, 'vulnerabilite')
  return map
})
// Ordre stable : actions, puis scénario, puis vulnérabilités (ordre d'insertion des clés).
const auditTechniques = computed(() => Object.keys(ttpOrigins.value))

watch(auditTechniques, loadD3fend, { immediate: true })

// Éditeur du bloc engagement (bouton « Modifier » du panneau, comme la maquette).
const engOpen = ref(false)
async function onEngSaved() {
  engOpen.value = false
  audit.value = await api.get(`/audits/${props.record.id}`).catch(() => audit.value)
}

// Valeurs par défaut de l'engagement/NDA, dérivées de l'audit pour faire gagner du
// temps à l'auditeur (il ne remplit que ce qui est propre à la mission). Les clauses
// NDA type décrivent les garanties réelles de la plateforme (cloisonnement, WORM, chiffrement).
const engagementDefaults = computed(() => {
  const a = audit.value || {}
  const clientNom = names.value.orgs[a.client_id] || 'le client'
  const apps = (a.applications || []).map((id) => nameOf('apps', id)).filter(Boolean)
  const clientCode = clientNom.normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .toUpperCase().replace(/[^A-Z0-9]+/g, '').slice(0, 14)
  const year = (a.date_debut || '').slice(0, 4) || String(new Date().getFullYear())
  const fenetres = a.date_debut && a.date_fin ? [`${a.date_debut} → ${a.date_fin}`] : []

  // Contexte lisible dérivé de l'audit, réutilisé dans les textes rédigés.
  const cat = a.categorie || 'pentest'
  const box = ({ 'black-box': 'boîte noire', 'grey-box': 'boîte grise', 'white-box': 'boîte blanche' }[a.type_test]
    || (a.type_test ? a.type_test : 'boîte grise'))
  const env = a.environnement || "l'environnement convenu"
  const refs = (a.referentiels_methodo || [])
  const refsTxt = refs.length ? refs.join(', ') : 'PTES et OWASP WSTG'
  const acteur = scenario.value?.acteur_emule
  const perimetreTxt = apps.length ? apps.join(', ') : 'le périmètre convenu'

  // Objectifs et livrables adaptés au type d'engagement (pentest / red team / BAS).
  const OBJECTIFS = {
    pentest: [
      `Identifier et qualifier les vulnérabilités exploitables du périmètre (${perimetreTxt}) en conditions réelles.`,
      "Évaluer l'impact métier d'une compromission et la profondeur d'accès atteignable.",
      'Formuler des recommandations de remédiation priorisées par le niveau de risque.',
    ],
    red_team: [
      'Évaluer la capacité de détection et de réaction des équipes défensives face à un adversaire réaliste'
        + (acteur ? ` (émulation ${acteur}).` : '.'),
      "Démontrer une chaîne d'attaque de bout en bout : accès initial → progression → atteinte de l'objectif.",
      'Mesurer les délais de détection (MTTD) et de réaction (MTTR) sur les TTP mis en œuvre.',
    ],
    bas: [
      "Valider l'efficacité des contrôles de sécurité en place face à un ensemble de TTP ATT&CK.",
      'Mesurer la couverture de détection et identifier les angles morts de la télémétrie.',
    ],
  }
  const LIVRABLES = {
    pentest: ["Lettre d'engagement signée", "Rapport de test d'intrusion (synthèse exécutive + détails techniques)",
      'Registre des vulnérabilités priorisées (CVSS et SLA de remédiation)', "Restitution orale et plan d'action"],
    red_team: ["Lettre d'engagement signée", "Rapport Red Team (récit d'attaque, chaîne ATT&CK, recommandations)",
      'Synthèse détection/réaction (MTTD/MTTR) à destination de la Blue Team', 'Restitution conjointe (purple debrief)'],
    bas: ["Lettre d'engagement signée", 'Rapport de simulation (couverture ATT&CK, verdicts par TTP)',
      'Matrice des angles morts de détection', "Recommandations d'amélioration de la télémétrie"],
  }

  return {
    objectifs: OBJECTIFS[cat] || OBJECTIFS.pentest,

    perimetre_inclus: apps.length ? apps : [],
    perimetre_exclus: [
      'Tout système, application ou plage réseau non explicitement listé au périmètre inclus.',
      'Attaques par déni de service (DoS/DDoS), sauf autorisation écrite explicite.',
      'Ingénierie sociale et intrusions physiques, sauf mention contraire au périmètre.',
      "Services tiers et infrastructures hébergées non maîtrisés par le client (autorisation de l'hébergeur requise).",
    ],

    regles_engagement:
      `Tests menés en approche ${box} sur ${env}, selon la méthodologie ${refsTxt}. `
      + 'Aucune exfiltration réelle de données : les preuves collectées sont limitées au strict nécessaire à la '
      + "démonstration de la vulnérabilité. Toute vulnérabilité critique susceptible d'affecter la disponibilité ou "
      + "l'intégrité des services fait l'objet d'une notification immédiate au contact d'urgence avant toute "
      + 'exploitation approfondie. Les tests destructifs et le déni de service sont proscrits sauf autorisation écrite. '
      + "En cas de découverte de données personnelles ou sensibles, l'auditeur interrompt l'action en cours et en "
      + 'informe sans délai le client.',

    fenetres_test: fenetres.length
      ? [...fenetres, "Actions à risque planifiées et confirmées avec le contact d'urgence ; tests hors heures ouvrées à privilégier."]
      : ["Fenêtre de test à convenir ; actions à risque planifiées et confirmées avec le contact d'urgence."],

    contacts_autorisation: ['Responsable habilité du client (RSSI ou équivalent) — nom, fonction et courriel à compléter'],
    contacts_urgence: [`Astreinte sécurité / SOC de ${clientNom} — joignable pendant la fenêtre de test (à compléter)`],

    sow: `SOW-${year}-${clientCode || 'CLIENT'}`,
    ref_nda: clientCode ? `NDA-${clientCode}-${year}` : `NDA-${year}`,
    niveau_intensite: 'Modéré — exploitation contrôlée, sans impact recherché sur la disponibilité des services.',
    livrables_attendus: LIVRABLES[cat] || LIVRABLES.pentest,

    clauses_legales:
      "Prestation exécutée dans le cadre du bon de commande (SOW) référencé et de l'accord de confidentialité (NDA) "
      + 'en vigueur, sous obligation de moyens. Le prestataire est tenu à la confidentialité et à la non-divulgation, '
      + "et déclare disposer d'une assurance responsabilité civile professionnelle en cours de validité. Sa "
      + 'responsabilité est limitée au montant de la prestation, hors faute lourde ou dolosive. Le traitement '
      + "d'éventuelles données personnelles est réalisé conformément au RGPD (accord de sous-traitance au titre de "
      + "l'article 28 le cas échéant).",

    nda_objet:
      'Sont réputées confidentielles toutes les informations techniques, organisationnelles ou personnelles '
      + `relatives au périmètre audité (${perimetreTxt}), aux vulnérabilités identifiées, aux preuves collectées et `
      + "aux livrables produits, quel qu'en soit le support. En sont exclues les informations publiques, celles déjà "
      + 'légitimement détenues, ou développées de manière indépendante par la partie réceptrice.',
    nda_duree: 'Trois (3) ans à compter de la fin de la mission, sans préjudice des obligations légales plus longues.',
    nda_traitement:
      'Données cloisonnées par client et marquées selon le protocole TLP ; accès tracé dans un journal '
      + 'tamper-evident ; preuves chiffrées au repos (AES-256-GCM). Aucun partage ni corrélation inter-clients. '
      + "Accès restreint aux seuls intervenants de la mission (besoin d'en connaître).",
    nda_restitution:
      "Restitution ou destruction certifiée de l'ensemble des données et preuves dans un délai de 30 jours suivant "
      + 'la diffusion du rapport final, sur demande écrite du client et attestée par le prestataire.',
    nda_droit: 'Droit français ; tribunaux compétents du ressort du siège du prestataire (à adapter au contrat).',
  }
})

// Ajout / édition / suppression d'une action de test depuis le drawer (le serveur reste
// l'autorité : un rôle sans droit E/S reçoit un 403 surfacé, cf. matrice RBAC).
const actionOpen = ref(false)
const editingAction = ref(null) // action en cours d'édition, ou null
function editAction(a) { editingAction.value = a }
async function onActionSaved() {
  actionOpen.value = false
  editingAction.value = null
  actions.value = await safeList('audit_actions', `?audit_id=${props.record.id}`)
}
async function delAction(a) {
  if (!window.confirm('Supprimer cette action de test ? Action journalisée.')) return
  try {
    await api.remove('audit_actions', a.id)
    actions.value = await safeList('audit_actions', `?audit_id=${props.record.id}`)
  } catch (e) {
    window.alert(e instanceof ApiError && e.status === 403
      ? 'Action refusée (droits ou cloisonnement).' : (e.message || 'Erreur.'))
  }
}

// Ajout d'une vulnérabilité liée à l'audit (client/audit pré-remplis et figés).
const vulnOpen = ref(false)
async function onVulnSaved() {
  vulnOpen.value = false
  vulns.value = await safeList('vulnerabilities', `?audit_id=${props.record.id}`)
}
// Création d'un exercice Purple rattaché à l'audit (audit_id/client_id préremplis, masqués).
const exerciceOpen = ref(false)
async function onExerciceSaved() {
  exerciceOpen.value = false
  exercices.value = await safeList('exercices', `?audit_id=${props.record.id}`)
}
const SEV_TONE = { critique: 'red', haute: 'amber', moyenne: 'cyan', basse: 'green' }
const sevPill = (s) => SEV_TONE[s] || 'gray'

// Génération de livrables ancrée sur l'audit (client/audit/TLP pré-remplis).
// Le serveur décide (can() + cloisonnement) ; le binaire ne transite jamais par l'API.
const DELIVERABLE_TYPES = [
  { v: 'engagement', label: "Lettre d'engagement" },
  { v: 'nda', label: 'NDA' },
  { v: 'rapport', label: 'Rapport PTES' },
]
const genBusy = ref(null)
const genMsg = ref(null)
const genLangue = ref('fr') // langue de génération des livrables (fr/en)
async function generateDeliverable(type) {
  genMsg.value = null
  genBusy.value = type
  try {
    await api.post('/deliverables/generate', {
      client_id: audit.value.client_id,
      audit_id: props.record.id,
      type,
      langue: genLangue.value,
      tlp: audit.value.tlp || 'AMBER',
    })
    genMsg.value = { kind: 'ok', text: `Livrable généré (${DELIVERABLE_LABELS[type] || type}).` }
    deliverables.value = await safeList('deliverables', `?audit_id=${props.record.id}`)
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) genMsg.value = { kind: 'ko', text: 'Génération refusée (droits ou cloisonnement).' }
    else genMsg.value = { kind: 'ko', text: e.message || 'Erreur de génération.' }
  } finally {
    genBusy.value = null
  }
}

const TLP_TONE = { RED: 'red', AMBER: 'amber', GREEN: 'green', WHITE: 'gray', CLEAR: 'gray' }
const statutPill = (s) => ({ termine: 'green', atteint: 'green', en_cours: 'cyan', traite: 'green',
  a_venir: 'gray', ouvert: 'amber', manque: 'red', clos: 'green', planifie: 'gray',
  genere: 'green', valide: 'green', diffuse: 'cyan',
  'succès': 'green', succes: 'green', 'échec': 'red', echec: 'red', partiel: 'amber', info: 'cyan' }[s] || 'gray')
const ptesStepClass = (j) => !j ? 'todo' :
  ({ termine: 'done', atteint: 'done', en_cours: 'run', saute: 'skip', manque: 'skip' }[j.statut] || 'todo')

// ── Cycle de jalon cliquable (maquette : cycleJalon) ────────────────────────
// Un clic fait avancer le jalon de la phase : a_venir → en_cours → atteint → manque → …
// Premier clic sur une phase non planifiée : crée le jalon en « en_cours ».
// Passage à « atteint » : date réelle posée au jour même si absente (comme la maquette).
// Le serveur décide (can() + RLS) et journalise ; un refus s'affiche sans casser le tiroir.
const JALON_CYCLE = ['a_venir', 'en_cours', 'atteint', 'manque']
const jalonBusy = ref(null) // phase en cours de mise à jour
const jalonMsg = ref(null)

async function cycleJalon(entry) {
  if (props.readonly || jalonBusy.value) return
  jalonMsg.value = null
  jalonBusy.value = entry.phase
  const today = new Date().toISOString().slice(0, 10)
  try {
    if (!entry.jalon) {
      await api.create('audit_milestones', {
        audit_id: props.record.id,
        client_id: audit.value.client_id,
        ptes_phase: entry.phase,
        statut: 'en_cours',
      })
    } else {
      const i = JALON_CYCLE.indexOf(entry.jalon.statut)
      const next = JALON_CYCLE[(i + 1) % JALON_CYCLE.length]
      const payload = { statut: next }
      if (next === 'atteint' && !entry.jalon.date_reelle) payload.date_reelle = today
      await api.update('audit_milestones', entry.jalon.id, payload)
    }
    milestones.value = await safeList('audit_milestones', `?audit_id=${props.record.id}`)
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) jalonMsg.value = 'Modification refusée (droits ou cloisonnement).'
    else jalonMsg.value = e.message || 'Erreur.'
  } finally {
    jalonBusy.value = null
  }
}

// Édition fine d'un jalon (ce que le cycle au clic ne couvre pas : dates planifiée/réelle
// et notes) + suppression. Sur une phase non planifiée, le formulaire crée le jalon.
// `livrable` reste masqué : hors du champ de saisie courant, mais conservé s'il existe
// (EntityForm construit le modèle depuis le schéma complet, valeur d'origine incluse).
const jalonForm = ref(null) // { phase, record } ou null
const JALON_HIDDEN = ['client_id', 'audit_id', 'ptes_phase', 'livrable']
function editJalon(entry) { jalonForm.value = { phase: entry.phase, record: entry.jalon } }
async function onJalonSaved() {
  jalonForm.value = null
  milestones.value = await safeList('audit_milestones', `?audit_id=${props.record.id}`)
}
async function delJalon() {
  const j = jalonForm.value?.record
  if (!j) return
  if (!window.confirm('Supprimer ce jalon ? Action journalisée.')) return
  try {
    await api.remove('audit_milestones', j.id)
    await onJalonSaved()
  } catch (e) {
    window.alert(e instanceof ApiError && e.status === 403
      ? 'Suppression refusée (droits ou cloisonnement).' : (e.message || 'Erreur.'))
  }
}

async function downloadDeliverable(d) {
  try {
    const res = await api.get(`/deliverables/${d.id}/download`)
    window.open(res.url, '_blank', 'noopener') // URL présignée courte, binaire hors API
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) window.alert('Livrable pas encore prêt.')
  }
}
const fmtDate = (iso) => (iso ? String(iso).slice(0, 10) : '—')
</script>

<template>
  <DetailDrawer :title="audit?.nom || 'Audit'" subtitle="audit" wide @close="emit('close')">
    <template v-if="!readonly" #actions>
      <button class="btn slim" @click="emit('edit', audit)">✎ Modifier</button>
    </template>

    <p v-if="loading" class="muted">Chargement…</p>
    <div v-else class="stack">

      <!-- KPI -->
      <div class="kpis">
        <div class="kpi"><div class="k-label">Avancement PTES</div><div class="k-value">{{ ptesPct }}%</div>
          <div class="k-foot">{{ doneMilestones }}/{{ PTES_ORDER.length }} phases</div></div>
        <div class="kpi"><div class="k-label">Actions de test</div><div class="k-value">{{ actions.length }}</div>
          <div class="k-foot">{{ exercices.length }} exercice(s) Purple</div></div>
        <!-- Légende « dont N » seulement si N > 0 : un « dont 0 » se relit comme une panne. -->
        <div class="kpi"><div class="k-label">Vulnérabilités liées</div><div class="k-value">{{ vulnsLinked }}</div>
          <div class="k-foot">
            <template v-if="vulnsViaActions">dont {{ vulnsViaActions }} découverte(s) par une action</template>
            <template v-else>rattachées à l'audit</template>
          </div></div>
        <div class="kpi"><div class="k-label">Statut</div>
          <div class="k-value sm"><span :class="['pill','pill-'+statutPill(audit.statut)]">{{ enumLabel(audit.statut) }}</span></div>
          <div class="k-foot"><span :class="['pill', 'pill-' + (TLP_TONE[audit.tlp] || 'gray')]">TLP:{{ audit.tlp }}</span></div></div>
      </div>

      <!-- Faits — carte d'identité (gabarit partagé FactCard/FactCell).
           Les cellules sans valeur affichent « — » plutôt que de disparaître : la grille
           dessine ses filets par la gouttière, une rangée trouée laisserait un aplat. -->
      <FactCard
        :glyph="clientInitials"
        eyebrow="Client"
        :eyebrow-icon="FACT_ICONS.client"
        :title="nameOf('orgs', audit.client_id)"
        :columns="3"
      >
        <template #head-aside>
          <span :class="['pill', 'pill-' + (CATEGORIE_AUDIT_TONE[audit.categorie] || 'violet')]">
            {{ enumLabel(audit.categorie) }}</span>
          <span v-if="audit.type_test" class="pill pill-gray">{{ enumLabel(audit.type_test) }}</span>
        </template>

        <FactCell label="Environnement" :icon="FACT_ICONS.environnement">
          <template v-if="audit.environnement">{{ enumLabel(audit.environnement) }}</template>
          <span v-else class="faint">—</span>
        </FactCell>

        <FactCell label="Priorité" :icon="FACT_ICONS.priorite">
          <div class="f-row">
            <span v-if="audit.priorite" :class="['pill', 'pill-' + (PRIORITE_TONE[audit.priorite] || 'gray')]">
              {{ audit.priorite }}</span>
            <span v-else class="faint">—</span>
            <span v-if="audit.budget" class="f-aside">{{ audit.budget }} j-h</span>
          </div>
        </FactCell>

        <!-- Fenêtre de test : « en cours » quand la date de fin manque (cf. `fenetre`). -->
        <FactCell label="Fenêtre" :icon="FACT_ICONS.fenetre">
          <div class="f-win">
            <span>{{ fenetre.debut }}</span>
            <span class="f-arrow">→</span>
            <span v-if="fenetre.fin">{{ fenetre.fin }}</span>
            <span v-else-if="fenetre.ouverte" class="f-open">en cours</span>
            <span v-else class="faint">—</span>
          </div>
        </FactCell>

        <FactCell wide label="Scénario de menace" :icon="FACT_ICONS.scenario">
          <div v-if="audit.scenario_id" class="f-row">
            <!-- Ouvrable seulement une fois le scénario chargé : CompanionPanel passe
                 l'enregistrement COMPLET à ScenarioDrawer, qui ne recharge pas par id. -->
            <button v-if="scenario" type="button" class="f-link"
                    @click="openCompanion('scenario', scenario)">{{ scenario.nom }}</button>
            <span v-else>{{ nameOf('scenarios', audit.scenario_id) }}</span>
            <span v-if="scenario?.acteur_emule" class="pill pill-violet">{{ scenario.acteur_emule }}</span>
          </div>
          <span v-else class="faint">—</span>
        </FactCell>

        <FactCell wide label="Applications cibles" :icon="FACT_ICONS.applications">
          <div v-if="applications.length" class="f-chips">
            <template v-for="a in applications" :key="a.id">
              <button v-if="a.rec" type="button" class="chip chip-btn"
                      @click="openCompanion('application', a.rec)">{{ a.nom }}</button>
              <span v-else class="chip">{{ a.nom }}</span>
            </template>
          </div>
          <span v-else class="faint">—</span>
        </FactCell>

        <FactCell wide label="Auditeurs" :icon="FACT_ICONS.auditeurs">
          <div v-if="auditeurs.length" class="f-chips">
            <template v-for="p in auditeurs" :key="p.id">
              <button v-if="p.rec" type="button" class="chip chip-btn av"
                      @click="openCompanion('ressource', p.rec)">
                <span class="f-avatar">{{ personInitials(p.nom) }}</span>{{ p.nom }}</button>
              <span v-else class="chip av">
                <span class="f-avatar">{{ personInitials(p.nom) }}</span>{{ p.nom }}</span>
            </template>
          </div>
          <span v-else class="faint">—</span>
        </FactCell>

        <FactCell v-if="audit.notes" wide label="Notes" :icon="FACT_ICONS.notes">
          <div class="prose">{{ audit.notes }}</div>
        </FactCell>

        <template v-if="(audit.referentiels_methodo || []).length" #footer>
          <span class="f-foot-lbl">Référentiels</span>
          <span v-for="r in audit.referentiels_methodo" :key="r" class="chip">{{ r }}</span>
        </template>
      </FactCard>

      <!-- Scénario CTI rattaché : TTP (techniques ATT&CK) -->
      <section v-if="scenario" class="panel">
        <div class="p-head">Scénario CTI · TTP
          <span v-if="scenario.acteur_emule" class="pill pill-violet">{{ scenario.acteur_emule }}</span>
          <span class="count">{{ matrixTechniques.length }} technique(s)</span>
        </div>
        <dl class="dl">
          <dt>Scénario</dt><dd>{{ scenario.nom }}</dd>
          <dt v-if="scenario.objectif">Objectif</dt>
          <dd v-if="scenario.objectif" class="prose">{{ scenario.objectif }}</dd>
          <dt v-if="scenario.sophistication">Sophistication</dt>
          <dd v-if="scenario.sophistication">{{ scenario.sophistication }}</dd>
        </dl>
        <AttckTtpMatrix :techniques="matrixTechniques"
                        description="Couverture ATT&amp;CK des actions de test de cet audit — techniques distinctes." />
      </section>

      <!-- Engagement (PTES pré-engagement) -->
      <section class="panel">
        <div class="p-head">Engagement
          <span v-if="eng" :class="['pill', eng.autorisation_signee ? 'pill-green' : 'pill-red']">
            {{ eng.autorisation_signee ? 'Autorisation signée' : 'Non signée' }}</span>
          <span class="spacer" />
          <button v-if="!readonly" class="btn slim" @click="engOpen = true">{{ eng ? '✎ Modifier' : "+ Renseigner" }}</button>
        </div>
        <p v-if="!eng" class="faint">Aucun bloc engagement saisi.</p>
        <dl v-else class="dl">
          <dt v-if="engHas('objectifs')">Objectifs</dt>
          <dd v-if="engHas('objectifs')"><ul class="ul"><li v-for="o in eng.objectifs" :key="o">{{ o }}</li></ul></dd>
          <dt v-if="engHas('perimetre_inclus') || engHas('perimetre_exclus')">Périmètre</dt>
          <dd v-if="engHas('perimetre_inclus') || engHas('perimetre_exclus')">
            <span v-for="p in (eng.perimetre_inclus || [])" :key="'i'+p" class="chip in" :title="p">{{ p }}</span>
            <template v-if="engHas('perimetre_exclus')">
              <div class="sub-lbl">Exclus</div>
              <ul class="ul out"><li v-for="p in eng.perimetre_exclus" :key="'e'+p">{{ p }}</li></ul>
            </template></dd>
          <dt v-if="eng.regles_engagement">Règles (RoE)</dt>
          <dd v-if="eng.regles_engagement" class="prose">{{ eng.regles_engagement }}</dd>
          <dt v-if="engHas('fenetres_test')">Fenêtres</dt>
          <dd v-if="engHas('fenetres_test')"><ul class="ul"><li v-for="w in eng.fenetres_test" :key="w">{{ w }}</li></ul></dd>
          <dt v-if="engHas('contacts_autorisation') || engHas('contacts_urgence')">Contacts</dt>
          <dd v-if="engHas('contacts_autorisation') || engHas('contacts_urgence')"><ul class="ul">
            <li v-for="c in (eng.contacts_autorisation || [])" :key="'a'+c">{{ c }} (autorisation)</li>
            <li v-for="c in (eng.contacts_urgence || [])" :key="'u'+c">{{ c }} (urgence)</li></ul></dd>
          <dt v-if="eng.sow || eng.ref_nda">SOW / NDA</dt>
          <dd v-if="eng.sow || eng.ref_nda">{{ eng.sow || '—' }} · {{ eng.ref_nda || '—' }}</dd>
          <dt v-if="engHas('livrables_attendus')">Livrables attendus</dt>
          <dd v-if="engHas('livrables_attendus')">
            <ul class="ul"><li v-for="l in eng.livrables_attendus" :key="l">{{ l }}</li></ul></dd>
          <dt v-if="eng.niveau_intensite">Intensité</dt><dd v-if="eng.niveau_intensite">{{ eng.niveau_intensite }}</dd>
          <dt v-if="eng.nda_objet || eng.nda_traitement">NDA</dt>
          <dd v-if="eng.nda_objet || eng.nda_traitement" class="prose">{{ eng.nda_objet || '' }}
            <template v-if="eng.nda_duree"> · durée : {{ eng.nda_duree }}</template>
            <template v-if="eng.nda_droit"> · {{ eng.nda_droit }}</template></dd>
        </dl>
      </section>

      <!-- Jalons PTES (bande de phases — clic = faire avancer le jalon) -->
      <section class="panel">
        <div class="p-head">Phases PTES <span v-if="!readonly" class="count">cliquer pour faire avancer</span></div>
        <p v-if="jalonMsg" class="err">{{ jalonMsg }}</p>
        <div class="ptes">
          <!-- En lecture seule les jalons restent affichés mais ne sont plus actionnables. -->
          <div v-for="j in jalonsByPhase" :key="j.phase" class="ptes-cell">
            <button type="button"
                    :class="['ptes-step', ptesStepClass(j.jalon), { busy: jalonBusy === j.phase }]"
                    :disabled="readonly || jalonBusy !== null"
                    :title="readonly ? '' : (j.jalon ? 'Faire avancer le jalon' : 'Planifier la phase (en cours)')"
                    @click="cycleJalon(j)">
              <span class="ph">{{ enumLabel(j.phase) }}</span>
              <span class="pm">{{ j.jalon ? enumLabel(j.jalon.statut) : 'non planifié' }}</span>
              <span class="pd"><template v-if="j.jalon && j.jalon.date_reelle"><span class="dl">date ·</span> {{ j.jalon.date_reelle }}</template></span>
            </button>
            <!-- Édition fine (dates, notes) : ce que le cycle au clic ne couvre pas. -->
            <button v-if="!readonly" type="button" class="ptes-edit"
                    :disabled="jalonBusy !== null"
                    :title="j.jalon ? 'Modifier le jalon' : 'Planifier le jalon (dates, notes)'"
                    aria-label="Modifier le jalon" @click.stop="editJalon(j)">✎</button>
          </div>
        </div>
      </section>

      <!-- Actions de test -->
      <section class="panel">
        <div class="p-head">Actions de test <span class="count">{{ actions.length }}</span>
          <span class="spacer" />
          <button v-if="!readonly" class="btn slim" @click="actionOpen = true">+ Ajouter une action</button>
        </div>
        <table v-if="actions.length" class="dense">
          <thead><tr><th>Phase</th><th>Titre</th><th>ATT&amp;CK</th><th>Résultat</th><th v-if="!readonly" class="act-col"></th></tr></thead>
          <tbody>
            <tr v-for="a in actions" :key="a.id">
              <td><span class="pill pill-violet">{{ enumLabel(a.ptes_phase) }}</span></td>
              <td>{{ a.titre }}</td>
              <td class="mono">{{ a.technique_attack ? refLabel('attack', a.technique_attack) : '—' }}</td>
              <td><span v-if="a.resultat" :class="['pill','pill-'+statutPill(a.resultat)]">{{ enumLabel(a.resultat) }}</span>
                <span v-else class="faint">—</span></td>
              <td v-if="!readonly" class="row-act">
                <button class="btn slim" title="Modifier" @click="editAction(a)">✎</button>
                <button class="btn slim danger" title="Supprimer" @click="delAction(a)">Suppr.</button>
              </td>
            </tr>
          </tbody>
        </table>
        <p v-else class="faint">Aucune action.</p>
      </section>

      <!-- Contre-mesures D3FEND — versant défensif des techniques de l'audit.
           Masqué quand il n'y a rien à montrer : contrairement aux panneaux d'entités
           ci-dessus, une liste vide ne dit rien d'actionnable à l'analyste. -->
      <section v-if="d3fend.length" class="panel">
        <div class="p-head">Contre-mesures D3FEND
          <span class="count">{{ d3fend.length }} mesure(s) · {{ auditTechniques.length }} technique(s)</span>
        </div>
        <MitreRefs catalog="d3fend" :ids="d3fend" :sources="d3fendSources" :origins="ttpOrigins" legend
                   note="Dérivées des techniques ATT&amp;CK de l'audit — actions de test, scénario CTI et vulnérabilités. Socle de correspondance partiel, cantonné à la tactique Detect." />
      </section>

      <!-- Vulnérabilités liées à l'audit -->
      <section class="panel">
        <div class="p-head">Vulnérabilités <span class="count">{{ vulns.length }}</span>
          <span class="spacer" />
          <button v-if="!readonly" class="btn slim" @click="vulnOpen = true">+ Ajouter une vulnérabilité</button>
        </div>
        <table v-if="vulns.length" class="dense">
          <thead><tr><th>Titre</th><th>Sévérité</th><th>Statut</th><th>CVE</th></tr></thead>
          <tbody>
            <!-- En hôte la ligne ouvre un compagnon à gauche ; en compagnon elle remplace
                 le panneau en place. `VulnDrawer` fusionne prop-par-dessus-fetch : ne
                 transmettre que l'id, jamais la ligne de liste (périmée). -->
            <tr v-for="v in vulns" :key="v.id" class="row-link"
                @click="openCompanion('vuln', { id: v.id })">
              <td>{{ v.titre || '—' }}</td>
              <td><span v-if="v.severite" :class="['pill','pill-'+sevPill(v.severite)]">{{ enumLabel(v.severite) }}</span>
                <span v-else class="faint">—</span></td>
              <td><span :class="['pill','pill-'+statutPill(v.statut)]">{{ enumLabel(v.statut) }}</span></td>
              <td class="mono">{{ v.cve || '—' }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else class="faint">Aucune vulnérabilité liée.</p>
      </section>

      <!-- Exercices Purple -->
      <section class="panel">
        <div class="p-head">Exercices Purple <span class="count">{{ exercices.length }}</span>
          <span class="spacer" />
          <button v-if="!readonly" class="btn slim" @click="exerciceOpen = true">+ Ajouter un exercice</button>
        </div>
        <table v-if="exercices.length" class="dense">
          <tbody>
            <!-- `ExerciceDrawer` pivote sur audit_id / client_id : transmettre l'enregistrement complet. -->
            <tr v-for="ex in exercices" :key="ex.id" class="row-link"
                @click="openCompanion('exercice', ex)">
              <td>{{ ex.nom }}</td><td>{{ ex.date || '—' }}</td>
              <td><span :class="['pill','pill-'+statutPill(ex.statut)]">{{ enumLabel(ex.statut) }}</span></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="faint">Aucun exercice rattaché.</p>
      </section>

      <!-- Livrables -->
      <section class="panel">
        <div class="p-head">Livrables <span class="count">{{ deliverables.length }}</span>
          <span class="spacer" />
          <div v-if="!readonly" class="gen-btns">
            <select v-model="genLangue" class="lang-sel" :disabled="genBusy !== null" title="Langue du livrable">
              <option value="fr">FR</option>
              <option value="en">EN</option>
            </select>
            <button v-for="ty in DELIVERABLE_TYPES" :key="ty.v" class="btn slim"
                    :disabled="genBusy !== null" @click="generateDeliverable(ty.v)">
              {{ genBusy === ty.v ? 'Génération…' : '+ ' + ty.label }}
            </button>
          </div>
        </div>
        <p v-if="genMsg" :class="['msg', genMsg.kind]">{{ genMsg.text }}</p>
        <table v-if="deliverables.length" class="dense">
          <tbody>
            <tr v-for="d in deliverables" :key="d.id">
              <td>{{ DELIVERABLE_LABELS[d.type] || d.type }}</td>
              <td>{{ fmtDate(d.created_at) }}</td>
              <td><span :class="['pill', 'pill-' + (TLP_TONE[d.tlp] || 'gray')]">TLP:{{ d.tlp }}</span></td>
              <td class="ta"><button class="btn slim" @click="downloadDeliverable(d)">Télécharger</button></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="faint">Aucun livrable généré.</p>
      </section>

    </div>

    <EngagementForm v-if="engOpen" :audit="audit" :defaults="engagementDefaults"
                    @saved="onEngSaved" @close="engOpen = false" />

    <EntityForm
      v-if="jalonForm"
      entity="audit_milestones"
      :fields="ENTITY_FIELDS.audit_milestones"
      :record="jalonForm.record"
      :prefill="{ audit_id: audit.id, client_id: audit.client_id, ptes_phase: jalonForm.phase }"
      :hidden="JALON_HIDDEN"
      :deletable="!!jalonForm.record"
      :title="(jalonForm.record ? 'Modifier le jalon · ' : 'Planifier la phase · ') + enumLabel(jalonForm.phase)"
      @saved="onJalonSaved"
      @delete="delJalon"
      @close="jalonForm = null"
    />

    <EntityForm
      v-if="actionOpen"
      entity="audit_actions"
      :fields="ENTITY_FIELDS.audit_actions"
      :prefill="{ audit_id: audit.id, client_id: audit.client_id }"
      :hidden="['audit_id', 'client_id']"
      title="Nouvelle action de test"
      @saved="onActionSaved"
      @close="actionOpen = false"
    />

    <EntityForm
      v-if="editingAction"
      entity="audit_actions"
      :fields="ENTITY_FIELDS.audit_actions"
      :record="editingAction"
      :hidden="['audit_id', 'client_id']"
      title="Modifier l'action de test"
      @saved="onActionSaved"
      @close="editingAction = null"
    />

    <EntityForm
      v-if="vulnOpen"
      entity="vulnerabilities"
      :fields="ENTITY_FIELDS.vulnerabilities"
      :prefill="{ audit_id: audit.id, client_id: audit.client_id }"
      :hidden="['audit_id', 'client_id']"
      evidence-upload
      title="Nouvelle vulnérabilité"
      @saved="onVulnSaved"
      @close="vulnOpen = false"
    />

    <EntityForm
      v-if="exerciceOpen"
      entity="exercices"
      :fields="ENTITY_FIELDS.exercices"
      :prefill="{ audit_id: audit.id, client_id: audit.client_id }"
      :hidden="['audit_id', 'client_id']"
      title="Nouvel exercice Purple"
      @saved="onExerciceSaved"
      @close="exerciceOpen = false"
    />
  </DetailDrawer>

  <!-- Panneau compagnon, monté en frère : son teleport le sort du DOM de ce tiroir, mais il
       reste un descendant de composant, ce qui lui fait hériter du registre d'appairage.
       Uniquement en hôte : en compagnon, c'est l'hôte qui nous remplace. -->
  <CompanionPanel
    v-if="companion && !readonly"
    :companion="companion"
    @open="companion = $event"
    @close="companion = null"
  />
</template>

<style scoped>
.stack{display:flex;flex-direction:column;gap:14px}
.slim{padding:3px 9px;font-size:11.5px}
.danger{color:var(--red);border-color:var(--c-red-bd)}
.act-col{width:1%}
.row-act{white-space:nowrap;display:flex;gap:6px;justify-content:flex-end}
.muted{color:var(--muted);font-size:13px}
.faint{color:var(--faint);font-size:12.5px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px}
.kpi{border:1px solid var(--border);border-radius:var(--r-mini);background:var(--surface-2);padding:10px 12px}
.k-label{font-size:10.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--faint)}
.k-value{font-family:var(--font-display);font-size:22px;color:var(--heading);margin:2px 0}
.k-value.sm{font-size:14px}
.k-foot{font-size:11.5px;color:var(--muted)}
.panel{border:1px solid var(--border);border-radius:var(--r-mini);background:var(--surface);padding:12px 14px}
.p-head{display:flex;align-items:center;gap:8px;font-family:var(--font-display);font-size:13.5px;color:var(--heading);margin-bottom:10px}
.count{color:var(--faint);font-size:12px;font-weight:normal}
.spacer{flex:1}
.gen-btns{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.lang-sel{border:1px solid var(--border);border-radius:var(--r-mini);background:var(--surface-2);
  color:var(--text);font-size:11.5px;padding:3px 6px}
.msg{padding:7px 11px;border-radius:var(--r-mini);font-size:12.5px;margin:0 0 10px}
.msg.ok{background:var(--c-green-bg);color:var(--c-green-tx)}
.msg.ko{background:var(--c-red-bg);color:var(--c-red-tx)}
/* minmax(0,1fr) et non 1fr : `1fr` vaut `minmax(auto,1fr)`, donc la colonne de valeurs ne
   pourrait pas descendre sous la largeur min-content de son contenu — un chip `nowrap` un peu
   long élargissait la grille au-delà du panneau et rognait tout le tiroir. */
.dl{display:grid;grid-template-columns:130px minmax(0,1fr);gap:8px 14px;margin:0;font-size:13px}
.dl dt{color:var(--muted)} .dl dd{margin:0;color:var(--text);word-break:break-word}
/* Géométrie du .chip normatif (base.css §0.3) : centre le texte quels que soient les jambages. */
.chip{display:inline-flex;align-items:center;height:22px;padding:0 9px;line-height:1;white-space:nowrap;
  background:var(--surface-3);border:1px solid var(--border-2);border-radius:var(--r-pill);
  font-size:11.5px;margin:0 4px 4px 0}
/* Seul chip alimenté par un champ libre « lines » : rogné net s'il est trop long (texte complet
   au survol via title) plutôt que débordant. Garde limitée à .chip.in — `overflow:hidden` place
   la ligne de base d'une boîte inline-flex sur son bord inférieur, ce qui décalerait les autres
   rangées de chips (Applications, Auditeurs, Référentiels). */
.chip.in{border-color:var(--c-green-bd);color:var(--c-green-tx);background:var(--c-green-bg);
  max-width:100%;overflow:hidden}
/* ── Contenu des cellules de la carte Faits ─────────────────────────────────
   Le gabarit (bandeau, filets, pied) vit dans FactCard/FactCell ; il ne reste ici que
   la mise en forme des VALEURS, propre à l'audit. */
.f-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.f-aside{color:var(--muted);font-size:12px}
.f-win{display:flex;align-items:baseline;gap:6px;flex-wrap:wrap;font-variant-numeric:tabular-nums}
.f-arrow{color:var(--faint)}
/* Un audit sans date de fin est en cours, pas incomplet : couleur d'accent, pas le gris
   d'une valeur absente. */
.f-open{color:var(--violet-accent)}
/* Le gap de la rangée remplace la marge du .chip local (héritée du gabarit de la maquette).
   `gap` interne : le .chip local d'AuditDrawer ne reprend pas celui de base.css §0.3, or les
   puces d'auditeur portent une pastille d'initiales avant le nom. */
.f-chips{display:flex;flex-wrap:wrap;gap:6px}
.f-chips .chip{margin:0;gap:6px}
/* Puce à pastille : un peu plus haute, et resserrée à gauche pour que la pastille affleure. */
.f-chips .chip.av{height:24px;padding-left:3px}
/* Chip actionnable : ouvre l'entité en panneau compagnon. Reste un <button> — le clavier
   et les lecteurs d'écran doivent le voir comme une commande, pas comme une étiquette. */
.chip-btn{cursor:pointer;font:inherit;font-size:11.5px;color:inherit;
  transition:border-color var(--t-fast) var(--ease), color var(--t-fast) var(--ease)}
.chip-btn:hover{border-color:var(--violet-accent);color:var(--violet-accent)}
.f-avatar{display:inline-flex;align-items:center;justify-content:center;width:18px;height:18px;
  border-radius:50%;background:var(--violet-soft);color:var(--violet-accent);
  font-size:9px;font-weight:600;flex:0 0 auto}
/* Lien textuel vers un compagnon — même affordance que .cell-link (base.css), sans le
   soulignement d'un lien de navigation : rien ne quitte la page. */
.f-link{border:0;background:none;padding:0;font:inherit;font-size:13px;cursor:pointer;
  color:var(--violet-accent);text-align:left}
.f-link:hover{text-decoration:underline}
.f-foot-lbl{font-family:var(--font-eyebrow);text-transform:uppercase;letter-spacing:.04em;
  font-size:10px;color:var(--faint);font-weight:var(--eyebrow-weight);margin-right:2px}
.ul{margin:0;padding-left:16px}
/* Les champs « lines » de l'engagement (périmètre exclu, livrables) contiennent des phrases
   entières : liste à puces, pas des chips — elles doivent pouvoir passer à la ligne. */
.sub-lbl{font-size:11px;color:var(--faint);text-transform:uppercase;letter-spacing:.04em;margin:6px 0 2px}
.ul.out li{color:var(--c-red-tx)}
.ul.out li::marker{color:var(--c-red-tx)}
.prose{white-space:pre-wrap;line-height:1.5}
.ptes{display:grid;grid-template-columns:repeat(auto-fit,minmax(96px,1fr));gap:6px}
/* Le crayon est un frère de la tuile, pas un enfant : un bouton ne peut pas en contenir
   un autre. La cellule porte le positionnement, la tuile occupe toute sa surface. */
.ptes-cell{position:relative;display:flex}
.ptes-edit{position:absolute;top:3px;right:3px;width:18px;height:18px;padding:0;line-height:1;
  border:0;background:transparent;color:var(--faint);border-radius:var(--r-mini);cursor:pointer;
  font-size:11px;opacity:0;transition:opacity .12s ease, color .12s ease}
.ptes-cell:hover .ptes-edit,.ptes-edit:focus-visible{opacity:1}
.ptes-edit:hover{color:var(--violet-accent)}
.ptes-edit:disabled{cursor:default}
.ptes-step{flex:1;min-width:0;border:1px solid var(--border);border-radius:var(--r-mini);padding:7px 8px;background:var(--surface-2);
  text-align:left;cursor:pointer;font:inherit;color:inherit;display:flex;flex-direction:column;
  transition:border-color .12s ease, transform .12s ease}
.ptes-step:hover:not(:disabled){border-color:var(--violet, var(--border-2));transform:translateY(-1px)}
.ptes-step:disabled{cursor:default}
.ptes-step.busy{opacity:.6}
.err{color:var(--c-red-tx);font-size:12.5px;margin:0 0 8px}
/* padding-right : réserve la place du crayon pour que le libellé ne passe pas dessous. */
.ptes-step .ph{display:block;font-size:11px;color:var(--heading);line-height:1.25;padding-right:14px}
/* Statut épinglé en bas (margin-top:auto) : aligné d'une phase à l'autre quel que soit le
   nombre de lignes du libellé ; en majuscules. La date occupe la ligne juste en dessous. */
.ptes-step .pm{display:block;font-size:9.5px;color:var(--faint);margin-top:auto;padding-top:6px;
  line-height:1.2;text-transform:uppercase;letter-spacing:.04em;font-weight:600}
.ptes-step .pd{display:block;font-size:10px;color:var(--faint);line-height:1.2;min-height:1.2em;
  margin-top:2px;font-variant-numeric:tabular-nums}
.ptes-step .pd .dl{opacity:.7}
.ptes-step.done{border-color:var(--c-green-bd);background:var(--c-green-bg)}
.ptes-step.run{border-color:var(--c-violet-bd);background:var(--c-violet-bg)}
.ptes-step.skip{opacity:.55}
.ttps{display:flex;flex-wrap:wrap;gap:6px;margin-top:4px}
/* Le gabarit de `table.dense` vient de styles/base.css. */
/* Ligne cliquable en panneau compagnon : ouvre l'entité à la place du panneau courant. */
table.dense tr.row-link{cursor:pointer}
table.dense tr.row-link:hover td{background:var(--row-active-bg);color:var(--violet-accent)}
.mono{font-size:11.5px}
.ta{text-align:right}
</style>
