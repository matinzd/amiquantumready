// POST /api/ssh/ with {"host": "ssh.example.com"}. Runs on demand as a Vercel function.
import type { APIRoute } from "astro";
import { handle, notAllowed } from "../../lib/net/handler";
import { checkSsh } from "../../lib/ssh/server";

export const prerender = false;
export const POST: APIRoute = ({ request }) => handle(request, checkSsh);
export const ALL: APIRoute = notAllowed;
