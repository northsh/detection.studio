<script lang="ts" setup>
import { Button } from "@/components/ui/button";
import { Share } from "lucide-vue-next";
</script>

<template>
  <Button class="flex h-8 gap-2" size="sm" variant="secondary">
    <Share class="h-3.5 w-3.5" />
    Share
  </Button>
</template>
