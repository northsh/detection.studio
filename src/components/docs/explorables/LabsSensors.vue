<script setup lang="ts">
/** Seven attacks on a cluster and the sensors whose log shows them. Switch sensors on and off. */
import { computed, ref } from "vue";
import { Check } from "lucide-vue-next";
import Explorable from "./Explorable.vue";
import { SENSORS, SENSOR_TESTS, seenBy, type Sensor } from "@/lib/explorables/labs";

const on = ref<Sensor[]>(["audit"]);
const toggle = (id: Sensor) => (on.value = on.value.includes(id) ? on.value.filter((s) => s !== id) : [...on.value, id]);
const seen = computed(() => seenBy(SENSOR_TESTS, on.value));
</script>

<template>
  <Explorable title="Attacks each sensor logged" test-id="labs-sensors">
    <div class="overflow-x-auto p-3">
      <table class="w-full min-w-[34rem] text-sm">
        <thead>
          <tr>
            <th class="px-2 pb-2 text-left align-bottom font-semibold" aria-live="polite">{{ seen }} of {{ SENSOR_TESTS.length }} in full</th>
            <th v-for="s in SENSORS" :key="s.id" class="w-[16%] pb-2 font-normal">
              <button
                type="button"
                role="switch"
                :aria-checked="on.includes(s.id)"
                class="w-[calc(100%-0.5rem)] rounded-md border px-1 py-1.5 text-xs font-medium"
                :class="on.includes(s.id) ? 'border-primary bg-primary text-primary-foreground' : 'text-muted-foreground hover:text-foreground'"
                @click="toggle(s.id)"
              >
                {{ s.name }}
              </button>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="t in SENSOR_TESTS" :key="t.id" class="border-t" :class="t.full.some((s) => on.includes(s)) ? '' : 'text-muted-foreground'">
            <th scope="row" class="px-2 py-2 text-left font-normal">{{ t.name }}</th>
            <td v-for="s in SENSORS" :key="s.id" class="text-center" :class="on.includes(s.id) ? '' : 'opacity-35'">
              <Check v-if="t.full.includes(s.id)" class="mx-auto size-4 text-primary" stroke-width="3" aria-label="Logged" />
              <span v-else-if="t.part?.[s.id]" class="text-xs text-muted-foreground">{{ t.part[s.id] }}</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </Explorable>
</template>
