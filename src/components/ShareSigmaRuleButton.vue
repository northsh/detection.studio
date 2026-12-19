<script lang="ts" setup>
import {Button} from '@/components/ui/button'
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogHeader,
    DialogTitle,
    DialogTrigger,
} from '@/components/ui/dialog'
import {Input} from '@/components/ui/input'
import {Label} from '@/components/ui/label'
import {Share} from "lucide-vue-next";
import {computed} from "vue";
import {useClipboard} from '@vueuse/core'
import {useRouter} from "vue-router";


const router = useRouter()


const shareUrl = computed(() => {
    return window.location.origin + router.resolve(router.currentRoute.value.fullPath).href
})

const {copy, isSupported} = useClipboard({
    source: ''
})


function share() {
    copy(shareUrl.value)
}
</script>

<template>
  <Dialog>
    <DialogTrigger as-child>
      <Button class="flex h-8 gap-2" size="sm" variant="secondary">
        <Share class="h-3.5 w-3.5" />
        <span class="max-md:sr-only">Share</span>
      </Button>
    </DialogTrigger>
    <DialogContent class="sm:max-w-[425px]">
      <DialogHeader>
        <DialogTitle> Share Sigma Rule </DialogTitle>
        <DialogDescription>
          Share your Sigma rule with others by sending them the link below.
        </DialogDescription>
      </DialogHeader>
      <div class="flex flex-col gap-2">
        <Label class="" for="name"> Shareable URL </Label>
        <Input id="name" :model-value="shareUrl" class="col-span-3" disabled />
        <Button v-if="isSupported" class="w-full" type="submit" variant="outline" @click="share">
          Copy
        </Button>
        <div v-else class="flex flex-col gap-2">
          <DialogDescription>
            Your browser does not support copying to clipboard.
          </DialogDescription>
        </div>
      </div>
    </DialogContent>
  </Dialog>
</template>
