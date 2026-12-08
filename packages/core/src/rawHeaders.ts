/**
 * Media types a raw passthrough may carry. Each is a download (a report or an
 * export), never something a browser should render: an upstream `text/html` or
 * `image/svg+xml` served from the adopter's origin would run as that origin.
 */
const RAW_CONTENT_TYPES = new Set([
  "text/csv",
  "application/x-ndjson",
  "application/ndjson",
  "application/octet-stream",
]);

const FALLBACK_CONTENT_TYPE = "application/octet-stream";

function allowedContentType(value: string | null): string {
  if (!value) return FALLBACK_CONTENT_TYPE;

  const mediaType = value.split(";")[0].trim().toLowerCase();
  return RAW_CONTENT_TYPES.has(mediaType) ? value : FALLBACK_CONTENT_TYPE;
}

function attachmentDisposition(value: string | null): string {
  if (!value) return "attachment";

  const params = value.indexOf(";");
  return params === -1 ? "attachment" : `attachment${value.slice(params)}`;
}

/**
 * The headers an adapter sends with an upstream body it passes through as bytes.
 *
 * The upstream `Content-Type` is kept only when it is on the allow-list, the
 * body is always a download (`Content-Disposition: attachment`, keeping the
 * upstream file name), and `nosniff` stops a browser from guessing a type the
 * allow-list refused. Caching is left to `applyResult`, which marks every
 * response `no-store`.
 */
export function rawPassthroughHeaders(upstream: Headers): Record<string, string> {
  return {
    "content-type": allowedContentType(upstream.get("content-type")),
    "content-disposition": attachmentDisposition(
      upstream.get("content-disposition"),
    ),
    "x-content-type-options": "nosniff",
  };
}
