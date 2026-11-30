import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
  // .claude/ can hold git worktrees of other branches; their tests are not ours.
  test: { exclude: [...configDefaults.exclude, ".claude/**"] },
});
