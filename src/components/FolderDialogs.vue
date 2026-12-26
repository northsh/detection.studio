<script lang="ts" setup>
/** The questions a folder workspace asks: where a new file goes, whether to delete, and whose change to keep. */
import { nextTick, ref, watch } from "vue";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { answerPath, conflictRequest, deleteFromDisk, deleteRequest, pathRequest, revertFile, saveFile } from "@/lib/folder/session";

const path = ref("");
const problem = ref("");
const busy = ref(false);
const field = ref<InstanceType<typeof Input> | null>(null);

watch(pathRequest, async (request) => {
  if (!request) return;
  path.value = request.path;
  problem.value = "";
  await nextTick();
  // The name is what usually changes, so it starts selected
  const input = field.value?.$el as HTMLInputElement | undefined;
  input?.focus();
  input?.setSelectionRange(path.value.lastIndexOf("/") + 1, path.value.replace(/\.ya?ml$/i, "").length);
});

async function savePath() {
  if (busy.value) return;
  busy.value = true;
  problem.value = (await answerPath(path.value)) ?? "";
  busy.value = false;
}

function confirmDelete() {
  const request = deleteRequest.value;
  deleteRequest.value = null;
  if (request) void deleteFromDisk(request.workspace, request.path);
}

function resolve(keep: "mine" | "disk") {
  const request = conflictRequest.value;
  conflictRequest.value = null;
  if (!request) return;
  if (keep === "mine") void saveFile(request.workspace, request.fileId, { overwrite: true });
  else void revertFile(request.workspace, request.fileId);
}
</script>

<template>
  <Dialog :open="!!pathRequest" @update:open="(open) => !open && (pathRequest = null)">
    <DialogContent class="sm:max-w-lg" data-sentry-mask data-test-id="folder-path">
      <form class="contents" @submit.prevent="savePath">
        <DialogHeader>
          <DialogTitle>{{ pathRequest?.move ? "Rename or move" : "Save the new file" }}</DialogTitle>
          <DialogDescription>A path inside {{ pathRequest?.workspace.folder }}. Folders that don't exist yet are created.</DialogDescription>
        </DialogHeader>
        <div class="space-y-1.5">
          <Input ref="field" v-model="path" aria-label="Path" spellcheck="false" autocapitalize="off" autocomplete="off" />
          <p v-if="problem" class="text-sm text-red-700 dark:text-red-400" role="alert">{{ problem }}</p>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" @click="pathRequest = null">Cancel</Button>
          <Button type="submit" :disabled="busy">{{ pathRequest?.move ? "Move" : "Save" }}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>

  <Dialog :open="!!deleteRequest" @update:open="(open) => !open && (deleteRequest = null)">
    <DialogContent class="sm:max-w-md" data-sentry-mask data-test-id="folder-delete">
      <DialogHeader>
        <DialogTitle>Delete the file?</DialogTitle>
        <DialogDescription class="break-words">
          {{ deleteRequest?.path }} is deleted from your computer. It does not go to the trash, so only version control or a backup can bring it back.
        </DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button variant="outline" @click="deleteRequest = null">Cancel</Button>
        <Button variant="destructive" @click="confirmDelete">Delete</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>

  <Dialog :open="!!conflictRequest" @update:open="(open) => !open && (conflictRequest = null)">
    <DialogContent class="sm:max-w-lg" data-sentry-mask data-test-id="folder-conflict">
      <DialogHeader>
        <DialogTitle>{{ conflictRequest?.disk === null ? "The file was deleted" : "The file changed on disk" }}</DialogTitle>
        <DialogDescription class="break-words">
          <template v-if="conflictRequest?.disk === null">
            {{ conflictRequest?.path }} was deleted outside the Studio after you opened it. Saving creates it again with your text.
          </template>
          <template v-else>
            {{ conflictRequest?.path }} was edited outside the Studio after you opened it. Saving your version replaces that edit, and loading the file drops
            yours.
          </template>
        </DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button variant="outline" @click="conflictRequest = null">Cancel</Button>
        <Button variant="outline" @click="resolve('disk')">{{ conflictRequest?.disk === null ? "Drop the text" : "Load the file" }}</Button>
        <Button @click="resolve('mine')">{{ conflictRequest?.disk === null ? "Save it again" : "Replace the file" }}</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
