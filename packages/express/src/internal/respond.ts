import { Readable } from "node:stream";
import type { ReadableStream as NodeReadableStream } from "node:stream/web";

import { Response } from "express";
import {
  applyResult,
  type AppliableResult,
  type CookieSecurityOptions,
  type ResponseAdapter,
} from "@seamless-auth/core";
import { transportOf } from "./transport.js";

/**
 * Express half of core's response contract: emit a cookie, clear a cookie, send
 * a body. Everything about what to emit is decided in core.
 *
 * `clearCookie` mirrors the set-path attributes on purpose. Express only forces
 * `expires`, and a clearing header without `Secure; SameSite=None` is dropped by
 * the browser in a cross-site response, leaving the session cookie in place.
 */
export function expressResponseAdapter(res: Response): ResponseAdapter {
  return {
    setCookie(command) {
      res.cookie(command.name, command.value, {
        httpOnly: command.httpOnly,
        secure: command.secure,
        sameSite: command.sameSite,
        path: command.path,
        domain: command.domain,
        maxAge: command.maxAgeSeconds * 1000,
        expires: command.expires,
      });
    },

    clearCookie(command) {
      res.clearCookie(command.name, {
        secure: command.secure,
        sameSite: command.sameSite,
        domain: command.domain,
        path: command.path,
        expires: command.expires,
      });
    },

    send(status, body) {
      if (body === undefined) {
        res.status(status).end();
        return;
      }

      res.status(status).json(body);
    },

    setHeader(name, value) {
      res.setHeader(name, value);
    },

    sendRaw(status, raw) {
      res.status(status).set(raw.headers);

      if (!raw.body) {
        res.end();
        return;
      }

      // A failure partway through cannot change a status already sent, so the
      // connection is cut and the client sees a truncated download, not a hang.
      Readable.fromWeb(raw.body as NodeReadableStream<Uint8Array>)
        .on("error", () => res.destroy())
        .pipe(res);
    },
  };
}

export function respond(
  res: Response,
  result: AppliableResult,
  opts: CookieSecurityOptions,
): void {
  applyResult(result, expressResponseAdapter(res), {
    ...opts,
    transport: transportOf(res.req),
  });
}
