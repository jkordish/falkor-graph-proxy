import { timingSafeEqual } from "node:crypto";
import type { FastifyReply, FastifyRequest } from "fastify";

function safeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);

  if (leftBuffer.length !== rightBuffer.length) {
    return false;
  }

  return timingSafeEqual(leftBuffer, rightBuffer);
}

function bearerTokenFromRequest(request: FastifyRequest): string | null {
  const header = request.headers.authorization;
  if (typeof header !== "string") {
    return null;
  }

  const match = header.match(/^Bearer\s+(.+)$/i);
  return match?.[1]?.trim() || null;
}

export function makeAuthPreHandler(expectedToken: string) {
  return async function requireBearerAuth(request: FastifyRequest, reply: FastifyReply) {
    const suppliedToken = bearerTokenFromRequest(request);
    if (!suppliedToken || !safeEqual(suppliedToken, expectedToken)) {
      return reply
        .code(401)
        .header("WWW-Authenticate", "Bearer")
        .send({ ok: false, error: "unauthorized" });
    }

    return undefined;
  };
}
