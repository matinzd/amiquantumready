// POST /api/tls/ with {"host": "example.com"}. Runs on demand as a Vercel function.
import type { APIRoute } from "astro";
import { handle, notAllowed } from "../../lib/net/handler";
import { checkTls } from "../../lib/tls/check";

export const prerender = false;
export const POST: APIRoute = ({ request }) => handle(request, checkTls);
export const ALL: APIRoute = notAllowed;
