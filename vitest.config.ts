import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
  // .claude/ can hold git worktrees of other branches; their tests are not ours.
  // e2e/ holds the Playwright suite (npm run test:e2e).
  test: { exclude: [...configDefaults.exclude, ".claude/**", "e2e/**"] },
});
