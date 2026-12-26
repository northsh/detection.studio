// Function to clone or update the Sigma repository at build time
import path from "path";
import { simpleGit } from "simple-git";
import { mkdir, access } from "fs/promises";
import { constants } from "fs";
import { writeSigmaIndex } from "./sigmaIndex.ts";

export default function sigmaRepoPlugin() {
  const REPO_URL = "https://github.com/SigmaHQ/sigma.git";
  const LOCAL_REPO_PATH = ".sigma-repo";

  if (process.env.CI) {
    return;
  }

  return {
    name: "sigma-repo-plugin",
    buildStart: async function () {
      console.log("Cloning or updating SigmaHQ repository...");

      try {
        const repoPath = path.resolve(LOCAL_REPO_PATH);
        const gitDirPath = path.join(repoPath, ".git");

        // Check if repo already exists
        let repoExists = false;
        try {
          await access(gitDirPath, constants.F_OK);
          repoExists = true;
        } catch {
          repoExists = false;
        }

        if (repoExists) {
          console.log("Repo exists, updating...");

          const git = simpleGit(repoPath);

          // Fetch the latest changes
          await git.fetch(["--depth", "1"]);

          // Get current branch name
          const branch = await git.branch();
          const currentBranch = branch.current || "master";

          // Pull latest changes (fetch + merge)
          await git.pull("origin", currentBranch, ["--depth", "1"]);

          console.log("Repository updated successfully.");
        } else {
          console.log("Repo does not exist, cloning...");

          // Ensure parent directory exists
          await mkdir(repoPath, { recursive: true });

          // Clone the repository
          await simpleGit().clone(REPO_URL, repoPath, ["--depth", "1", "--single-branch", "--branch", "master"]);

          console.log("Repository cloned successfully.");
        }

        await writeSigmaIndex(repoPath);
        console.log("Sigma rules index generated successfully.");
      } catch (error) {
        console.error("Error in sigma-repo-plugin:", error);
      }
    },
  };
}
