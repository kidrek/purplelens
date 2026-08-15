<script setup>
// Cellule d'une <FactCard> : libellé en sur-titre (avec icône optionnelle) puis valeur.
// La valeur passe par le slot par défaut — texte, pill, chips, lien : la cellule ne
// présume rien de sa forme.
//
// `wide` : la cellule occupe toute la largeur de la grille. À utiliser dès que la valeur
// est une liste de chips ou une phrase, qui respirent mal dans une colonne étroite.
defineProps({
  label: { type: String, default: '' },
  // Icône SVG (chaîne), au gabarit DA : viewBox 24, currentColor, stroke 1.7.
  icon: { type: String, default: '' },
  wide: { type: Boolean, default: false },
})
</script>

<template>
  <div :class="['fc-cell', { wide }]">
    <div v-if="label" class="fc-lbl">
      <span v-if="icon" class="fc-ico" v-html="icon"></span>{{ label }}
    </div>
    <div class="fc-val"><slot /></div>
  </div>
</template>

<style scoped>
/* Le fond opaque de la cellule est ce qui rend visibles les filets de la grille parente
   (dont la gouttière laisse voir --border-2) : ne pas le retirer. */
.fc-cell{background:var(--surface);padding:11px 15px;min-width:0}
.fc-cell.wide{grid-column:1 / -1}
.fc-lbl{display:flex;align-items:center;gap:6px;font-family:var(--font-eyebrow);
  text-transform:uppercase;letter-spacing:.04em;font-size:10px;color:var(--faint);
  font-weight:var(--eyebrow-weight)}
.fc-val{font-size:13px;color:var(--text);margin-top:4px;min-width:0}
.fc-ico{display:inline-flex;width:13px;height:13px;color:var(--faint)}
.fc-ico :deep(svg){width:100%;height:100%;display:block}
</style>
