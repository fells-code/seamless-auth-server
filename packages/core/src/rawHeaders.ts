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

/** Whether an upstream body is JSON. A missing type is read as JSON, the API's default. */
export function isJsonContentType(
  contentType: string | null | undefined,
): boolean {
  return !contentType || /\bjson\b/i.test(contentType);
}

// Rebuilt from the media type and a charset rather than forwarded: a value such
// as "text/csv, text/html" (two upstream headers joined) passes a check on its
// first type while a browser acts on the last.
function allowedContentType(value: string | null): string {
  if (!value || value.includes(",")) return FALLBACK_CONTENT_TYPE;

  const [type, ...params] = value.split(";");
  const mediaType = type.trim().toLowerCase();
  if (!RAW_CONTENT_TYPES.has(mediaType)) return FALLBACK_CONTENT_TYPE;

  const charset = params
    .map((param) => param.trim().toLowerCase())
    .find((param) => /^charset=[a-z0-9_-]+$/.test(param));
  return charset ? `${mediaType}; ${charset}` : mediaType;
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
export function rawPassthroughHeaders(
  upstream: Headers,
): Record<string, string> {
  return {
    "content-type": allowedContentType(upstream.get("content-type")),
    "content-disposition": attachmentDisposition(
      upstream.get("content-disposition"),
    ),
    "x-content-type-options": "nosniff",
  };
}
