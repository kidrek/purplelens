// Tons (pills) partagés entre la liste des scénarios et leur drawer — une seule
// source de vérité pour la correspondance valeur -> couleur (classes .pill-*).
export const ENGAGEMENT_LABEL = { 'red-team': 'Red', 'purple-team': 'Purple', 'tabletop': 'Tabletop', 'assumed-breach': 'Assumed Breach' }
export const ENGAGEMENT_TONE = { 'red-team': 'red', 'purple-team': 'violet', 'tabletop': 'cyan', 'assumed-breach': 'amber' }
export const TLP_TONE = { RED: 'red', AMBER: 'amber', GREEN: 'green', WHITE: 'gray', CLEAR: 'gray' }
// Gradation de sophistication : neutre -> alerte à mesure que le niveau requis monte.
export const SOPH_TONE = { basique: 'gray', intermediaire: 'cyan', avancee: 'amber', apt: 'red' }
// Crédibilité Admiralty (1..6) : 1-2 fiable, 3 possible, 4 douteuse, 5-6 faible.
export const credTone = (v) => (v <= 2 ? 'green' : v === 3 ? 'cyan' : v === 4 ? 'amber' : 'gray')

// Statut d'un exercice Purple (= statut d'audit) -> ton de pill. Progression neutre :
// planifié (à venir) -> en cours (actif, violet) -> terminé (vert), suspendu (alerte),
// annulé (neutre). Source unique partagée liste + tiroir.
export const STATUT_EXO_TONE = { planifie: 'blue', en_cours: 'violet', termine: 'green', suspendu: 'amber', annule: 'gray' }

// Sévérité d'une vulnérabilité -> ton de pill. `elevee` est un synonyme historique de
// `haute` présent dans d'anciens imports. Source unique partagée par les tiroirs qui
// listent des vulnérabilités (Organisation, Personne).
export const SEVERITE_TONE = { critique: 'red', haute: 'amber', elevee: 'amber', moyenne: 'cyan', basse: 'green' }

// Priorité P1..P4 -> ton de pill. P1 traite un angle mort critique, P4 un chantier de fond.
// Vocabulaire commun aux tickets de détection ET aux audits (même échelle dans fields.js) :
// une seule table, sans quoi un P2 s'afficherait ambre sur un ticket et gris sur un audit.
export const PRIORITE_TONE = { P1: 'red', P2: 'amber', P3: 'cyan', P4: 'gray' }

// Catégorie d'audit (cahier §A000.1) -> ton de pill. La couleur dit l'intention offensive :
// Red Team émule un adversaire (rouge), le pentest cherche des vulnérabilités (cyan, neutre),
// la BAS rejoue des TTP pour mesurer la détection (ambre, versant défensif). Le violet reste
// réservé aux exercices Purple, qui se greffent sur un audit sans être une catégorie d'audit.
export const CATEGORIE_AUDIT_TONE = { red_team: 'red', pentest: 'cyan', bas: 'amber' }

// Statut d'un ticket de détection -> ton de pill. Progression : ouvert (rien n'est en
// place, rouge) -> en cours (ambre) -> traité (règle écrite, en attente de validation,
// cyan) -> clos (validé, vert). Auparavant toutes les valeurs étaient rendues en cyan,
// ce qui masquait l'avancement.
export const STATUT_TICKET_TONE = { ouvert: 'red', en_cours: 'amber', traite: 'cyan', clos: 'green' }

// Catégorie D3FEND (Harden/Detect/Isolate/Deceive/Evict/Restore) -> ton de pill. Source
// unique de la puce de catégorie rendue par MitreRefs, donc du tiroir Scénario, Ticket,
// Vulnérabilité et Exercice à la fois. `Detect` est sur la couleur maîtresse : c'est la
// catégorie de l'écrasante majorité des mesures portées par un ticket de détection.
// `Deceive` reprend le bleu que `Detect` libère.
export const D3FEND_CATEGORY_TONE = { Harden: 'green', Detect: 'violet', Isolate: 'amber',
                                      Deceive: 'blue', Evict: 'red', Restore: 'cyan' }

// Origine d'une technique ATT&CK dans un audit -> ton de pastille. L'ordre est celui de
// l'affichage, JAMAIS une précédence : les pastilles sont cumulées (une technique à la
// fois jouée en action de test et prévue au scénario en porte deux), parce que le
// recoupement est le cas courant — sur le jeu de démo, toutes les techniques du scénario
// sont aussi des actions de test — et qu'une couleur unique le masquerait.
// Cyan et non bleu pour le scénario : à 6 px un bleu et le violet sont indiscernables,
// or « testée + prévue au scénario » est justement la paire la plus fréquente.
export const TTP_ORIGIN_ORDER = ['action', 'scenario', 'vulnerabilite']
export const TTP_ORIGIN_TONE = { action: 'violet', scenario: 'cyan', vulnerabilite: 'amber' }

// Verdict défensif d'une étape (spec §2) -> ton de pill. Source unique partagée entre le
// tiroir d'exercice et la page de détail /exercices/:id. « prévenu » et « alerté » comptent
// tous deux comme une détection réussie (vert) — cohérent avec l'agrégation `detected` et la
// barre de posture ; « journalisé » = signal capté mais non alerté (ambre) ; « sans
// télémétrie » = angle mort (rouge) ; « non testé » = neutre.
export const VERDICT_TONE = { prevented: 'green', alerted: 'green', logged: 'amber', no_telemetry: 'red', not_tested: 'gray' }
