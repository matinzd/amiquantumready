import { getCollection, type CollectionEntry } from "astro:content";
import { sortNews, type NewsItem } from "./awareness";

export type NewsEntry = NewsItem & { entry: CollectionEntry<"news"> };

/** All news items with their content entries, newest first. */
export const getNewsEntries = async (): Promise<NewsEntry[]> =>
  sortNews((await getCollection("news")).map((entry) => ({ id: entry.id, ...entry.data, entry })));

/** All news items, newest first. */
export const getNews = async (): Promise<NewsItem[]> =>
  (await getNewsEntries()).map(({ entry: _entry, ...item }) => item);
