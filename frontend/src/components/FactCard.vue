<script setup>
// Carte d'identité — gabarit DA partagé pour présenter les métadonnées d'une entité.
//
// Extrait de la carte d'application (AppDrawer, « .id-card ») pour être réutilisé par les
// autres tiroirs : une liste <dl> en deux colonnes s'étire mal dans un tiroir `wide`, où
// elle produit une colonne de texte et beaucoup de vide, sans hiérarchie entre l'entité de
// rattachement et les champs secondaires.
//
// Structure : bandeau d'en-tête (glyphe + entité principale + puces d'état), puis grille de
// cellules séparées par des filets, puis pied optionnel (chips, mentions).
//
// CONTRAINTE DE POSE : les filets de la grille sont dessinés par un `gap:1px` laissant voir
// le fond `--border-2` de la grille. Une rangée incomplète (2 cellules sur une grille à 3
// colonnes) laisserait donc apparaître un aplat de bordure à la place de la cellule
// manquante. Les appelants remplissent leurs rangées — une cellule sans valeur affiche
// « — », elle ne disparaît pas.
defineProps({
  // Initiales affichées dans le glyphe violet. Vide = pas de glyphe.
  glyph: { type: String, default: '' },
  // Sur-titre du bandeau (ex. « Client ») et son icône SVG optionnelle.
  eyebrow: { type: String, default: '' },
  eyebrowIcon: { type: String, default: '' },
  title: { type: String, default: '' },
  subtitle: { type: String, default: '' },
  columns: { type: Number, default: 2 },
})
</script>

<template>
  <section class="fc">
    <div v-if="glyph || title || eyebrow" class="fc-head">
      <div v-if="glyph" class="fc-glyph">{{ glyph }}</div>
      <div class="fc-id">
        <div v-if="eyebrow" class="fc-eyebrow">
          <span v-if="eyebrowIcon" class="fc-ico" v-html="eyebrowIcon"></span>{{ eyebrow }}
        </div>
        <div v-if="title" class="fc-name">{{ title }}</div>
        <div v-if="subtitle" class="fc-sub">{{ subtitle }}</div>
      </div>
      <div v-if="$slots['head-aside']" class="fc-aside"><slot name="head-aside" /></div>
    </div>

    <!-- Cellules : <FactCell>, dont la racine porte la classe .fc-cell. -->
    <div class="fc-grid" :style="{ gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` }">
      <slot />
    </div>

    <div v-if="$slots.footer" class="fc-foot"><slot name="footer" /></div>
  </section>
</template>

<style scoped>
/* Pas de marge extérieure : l'espacement appartient au conteneur de l'appelant
   (`.stack` avec `gap` dans les tiroirs, marge explicite ailleurs). */
.fc{border:1px solid var(--border);border-radius:12px;overflow:hidden}
.fc-head{display:flex;align-items:center;gap:12px;padding:14px 15px;background:var(--surface-2);
  border-bottom:1px solid var(--border-2)}
.fc-glyph{width:42px;height:42px;flex:0 0 auto;border-radius:10px;background:var(--violet-soft);
  color:var(--violet-accent);display:flex;align-items:center;justify-content:center;
  font-family:var(--font-display);font-weight:600;font-size:15px}
.fc-id{min-width:0;flex:1}
.fc-eyebrow{display:flex;align-items:center;gap:6px;font-family:var(--font-eyebrow);
  text-transform:uppercase;letter-spacing:.05em;font-size:10px;color:var(--faint);
  font-weight:var(--eyebrow-weight)}
.fc-name{font-family:var(--font-display);font-size:15px;font-weight:600;color:var(--heading);
  margin-top:1px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fc-sub{font-size:11.5px;color:var(--muted);margin-top:1px}
/* Puces d'état à droite du bandeau : elles ne se compriment jamais, c'est le nom qui
   s'ellipse (d'où le `white-space:nowrap` sur .fc-name). */
.fc-aside{flex:0 0 auto;display:flex;flex-wrap:wrap;justify-content:flex-end;gap:6px}
/* Filets dessinés par la gouttière : cf. CONTRAINTE DE POSE ci-dessus. */
.fc-grid{display:grid;gap:1px;background:var(--border-2)}
.fc-foot{display:flex;flex-wrap:wrap;align-items:center;gap:7px;padding:11px 15px;
  border-top:1px solid var(--border-2)}
.fc-foot :deep(.chip){margin:0}
.fc-ico{display:inline-flex;width:13px;height:13px;color:var(--faint)}
.fc-ico :deep(svg){width:100%;height:100%;display:block}
</style>
