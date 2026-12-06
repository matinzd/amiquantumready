// The components news MDX files can use without importing them.
import Check from "./Check.astro";
import Limits from "./Limits.astro";
import Terminal from "./Terminal.astro";
import RssCheck from "./rss/Check.astro";
import RssLimits from "./rss/Limits.astro";
import RssTerminal from "./rss/Terminal.astro";

export const newsComponents = { Check, Limits, Terminal };
export const rssNewsComponents = {
  Check: RssCheck,
  Limits: RssLimits,
  Terminal: RssTerminal,
} satisfies Record<keyof typeof newsComponents, unknown>;
