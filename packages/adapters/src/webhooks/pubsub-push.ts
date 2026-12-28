import type { KeyObject } from "node:crypto";
import { verify } from "node:crypto";
import * as z from "zod";

const PUSH_ISSUERS = new Set(["accounts.google.com", "https://accounts.google.com"]);
const CLOCK_SKEW_MS = 5 * 60 * 1000;

const pushHeaderSchema = z.object({ alg: z.literal("RS256"), kid: z.string() });
const pushClaimsSchema = z.object({
  iss: z.string(),
  aud: z.string(),
  email: z.string().optional(),
  email_verified: z.boolean().optional(),
  exp: z.number(),
  iat: z.number(),
});

function parseJson(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

function base64UrlText(value: string): string {
  return Buffer.from(value, "base64url").toString("utf8");
}

/**
 * True when a Pub/Sub push carries a current ID token for this audience and service account.
 * Callers supply the signing-key lookup so each provider can keep its own cert cache.
 */
export async function verifyPubSubPushToken(input: {
  jwt: string;
  audience: string;
  email: string;
  now: number;
  signingKey: (kid: string) => Promise<KeyObject | undefined>;
}): Promise<boolean> {
  const [header, payload, signature, ...rest] = input.jwt.split(".");
  if (!header || !payload || !signature || rest.length) return false;
  const parsedHeader = pushHeaderSchema.safeParse(parseJson(base64UrlText(header)));
  if (!parsedHeader.success) return false;
  const key = await input.signingKey(parsedHeader.data.kid);
  if (
    !key ||
    !verify(
      "RSA-SHA256",
      Buffer.from(`${header}.${payload}`),
      key,
      Buffer.from(signature, "base64url"),
    )
  ) {
    return false;
  }
  const claims = pushClaimsSchema.safeParse(parseJson(base64UrlText(payload)));
  if (!claims.success) return false;
  return (
    PUSH_ISSUERS.has(claims.data.iss) &&
    claims.data.aud === input.audience &&
    claims.data.email === input.email &&
    Boolean(claims.data.email_verified) &&
    claims.data.exp * 1000 > input.now - CLOCK_SKEW_MS &&
    claims.data.iat * 1000 < input.now + CLOCK_SKEW_MS
  );
}
