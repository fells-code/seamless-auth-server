import {
  BodyTooLargeError,
  readCappedBytes,
  readCappedResponse,
} from "../dist/index.js";

function chunked(chunks) {
  let cancelled = false;
  const stream = new ReadableStream({
    pull(controller) {
      const next = chunks.shift();
      if (next === undefined) controller.close();
      else controller.enqueue(new TextEncoder().encode(next));
    },
    cancel() {
      cancelled = true;
    },
  });
  return { stream, wasCancelled: () => cancelled };
}

describe("readCappedBytes", () => {
  it("reads a body up to the limit", async () => {
    const { stream } = chunked(["ab", "cd"]);

    const bytes = await readCappedBytes(stream, 4);

    expect(new TextDecoder().decode(bytes)).toBe("abcd");
  });

  it("stops and cancels the stream as soon as the limit is passed", async () => {
    const { stream, wasCancelled } = chunked(["ab", "cd", "e", "never read"]);

    await expect(readCappedBytes(stream, 4)).rejects.toBeInstanceOf(
      BodyTooLargeError,
    );
    expect(wasCancelled()).toBe(true);
  });

  it("reads no body as empty", async () => {
    await expect(readCappedBytes(null, 4)).resolves.toHaveLength(0);
  });
});

describe("readCappedResponse", () => {
  it("refuses a declared length over the limit without reading", async () => {
    const response = new Response("abcdef", {
      headers: { "content-length": "6" },
    });

    await expect(readCappedResponse(response, 4)).rejects.toBeInstanceOf(
      BodyTooLargeError,
    );
  });

  it("refuses an undeclared body over the limit", async () => {
    const { stream } = chunked(["abc", "def"]);

    await expect(
      readCappedResponse(new Response(stream), 4),
    ).rejects.toBeInstanceOf(BodyTooLargeError);
  });
});
