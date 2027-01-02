<script setup lang="ts">
import Cards from "@/components/docs/Cards.vue";
import Card from "@/components/docs/Card.vue";
</script>

<template>
  <div class="docs-prose" data-test-id="not-found">
    <p>A page can move when the handbook is reorganised. Check the address for a typo, or start again from one of these pages.</p>
    <Cards>
      <Card href="/docs">Start at the handbook home.</Card>
      <Card title="Studio" icon="studio" href="/">Open Studio.</Card>
      <Card title="Labs" icon="labs" href="/labs">Browse recorded Labs tests.</Card>
      <Card title="Rule browser" icon="browser" href="/browser">Search the rule browser.</Card>
    </Cards>
  </div>
</template>
