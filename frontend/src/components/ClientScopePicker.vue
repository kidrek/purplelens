<script setup>
import { computed, ref, nextTick } from 'vue'
import { useI18n } from 'vue-i18n'
import { useUiStore } from '../stores/ui'
import { useClientScope } from '../composables/useClientScope'
import { icons } from '../icons'
import RefacSelect from './RefacSelect.vue'

// Sélecteur de PÉRIMÈTRE client de la barre du haut : 0..n organisations clientes.
// Le panneau réutilise RefacSelect en mode multiple (autocomplétion, chips retirables,
// navigation clavier) plutôt que de redupliquer cette logique. Le périmètre n'est qu'un
// confort d'affichage : toute autorisation reste décidée par le serveur.
const { t } = useI18n()
const ui = useUiStore()
const { ids, active } = useClientScope()

const open = ref(false)
const root = ref(null)

// Options = TOUS les clients accessibles (et non scope.options, qui se restreint au
// périmètre courant : on doit pouvoir en ajouter un autre depuis le panneau).
const allOptions = computed(() =>
  ui.clients.map((c) => ({ id: c.id, label: `${c.code || ''} ${c.nom}`.trim() })))

const label = computed(() => {
  const n = ids.value.length
  if (!n) return t('common.all_clients')
  if (n === 1) {
    return allOptions.value.find((o) => o.id === ids.value[0])?.label
      || t('common.client_scope_n', { n })
  }
  return t('common.client_scope_n', { n })
})

function toggle() {
  open.value = !open.value
  // Le champ de recherche de RefacSelect n'existe qu'une fois le panneau rendu.
  if (open.value) nextTick(() => root.value?.querySelector('input')?.focus())
}

// Fermeture au clic/tabulation en dehors : `focusout` porte sur le conteneur entier,
// relatedTarget indique où va le focus (null = clic hors fenêtre / élément non focusable).
function onFocusOut(e) {
  if (!root.value?.contains(e.relatedTarget)) open.value = false
}

function clear() {
  ui.clearActiveClients()
  open.value = false
}
</script>

<template>
  <div ref="root" class="scope" @focusout="onFocusOut" @keydown.esc="open = false">
    <button
      class="trigger" :class="{ on: active }" @click="toggle"
      aria-haspopup="listbox" :aria-expanded="open" :title="t('common.client_scope')"
    >
      <span class="ico" v-html="icons.building"></span>
      <span class="lbl">{{ label }}</span>
      <span
        v-if="active" class="clear" role="button" tabindex="0"
        :aria-label="t('common.client_scope_clear')" :title="t('common.client_scope_clear')"
        @click.stop="clear" @keydown.enter.stop="clear"
      >✕</span>
      <span class="chev">{{ open ? '⌃' : '⌄' }}</span>
    </button>

    <div v-if="open" class="panel">
      <RefacSelect
        :options="allOptions" multiple
        :model-value="ids"
        :placeholder="t('common.client_scope_ph')"
        @update:model-value="ui.setActiveClients($event)"
      />
      <button v-if="active" class="reset" @click="clear">
        {{ t('common.all_clients') }}
      </button>
    </div>
  </div>
</template>

<style scoped>
.scope{position:relative}
.trigger{display:inline-flex;align-items:center;gap:7px;height:34px;padding:0 10px;
  border:1px solid var(--border-field);border-radius:8px;background:var(--field);
  color:var(--muted);font:inherit;font-size:12.5px;cursor:pointer;
  transition:border-color var(--t),color var(--t)}
.trigger:hover{border-color:var(--violet);color:var(--violet-accent,var(--violet))}
.trigger.on{border-color:var(--c-violet-bd);background:var(--c-violet-bg);color:var(--c-violet-tx)}
.ico{display:inline-flex}
.ico :deep(svg){width:15px;height:15px}
.lbl{max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.clear{color:var(--muted);font-size:11px;cursor:pointer}
.clear:hover{color:var(--violet-accent,var(--violet))}
.chev{font-size:11px}
.panel{position:absolute;right:0;top:calc(100% + 6px);z-index:40;width:300px;padding:8px;
  background:var(--surface);border:1px solid var(--border);border-radius:var(--r-card);
  box-shadow:var(--shadow)}
.reset{width:100%;margin-top:6px;padding:7px 9px;border:0;border-top:1px solid var(--border-2);
  background:transparent;color:var(--muted);font:inherit;font-size:12px;text-align:left;cursor:pointer}
.reset:hover{color:var(--violet-accent,var(--violet))}
</style>
