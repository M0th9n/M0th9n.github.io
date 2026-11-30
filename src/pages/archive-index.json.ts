import type { APIRoute } from "astro";
import { toArchivePost } from "../utils/archive-utils";
import { getSortedPostsList } from "../utils/content-utils";

export const GET: APIRoute = async () => {
	const posts = (await getSortedPostsList()).map(toArchivePost);
	return new Response(JSON.stringify({ posts }), {
		headers: { "Content-Type": "application/json; charset=utf-8" },
	});
};
