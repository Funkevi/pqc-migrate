import { generateKeyPairSync, createECDH, publicEncrypt } from "node:crypto";
import jwt from "jsonwebtoken";
import { secp256k1 } from "@noble/curves/secp256k1"; // EXPECT: js-elliptic

// generateKeyPairSync('rsa') in a comment must not match.

export function keys() {
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 }); // EXPECT: js-generate-keypair
  const ecdh = createECDH("prime256v1"); // EXPECT: js-ecdh
  const ct = publicEncrypt(publicKey, Buffer.from("hi")); // EXPECT: js-rsa-encryption
  return { ecdh, ct, secp256k1 };
}

export async function webcrypto() {
  return crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, // EXPECT: js-webcrypto-key-agreement
    true,
    ["deriveKey"],
  );
}

export const sign = (p: object, k: string) => jwt.sign(p, k, { algorithm: "ES256" }); // EXPECT: jwt-classical-alg

export const tlsOptions = {
  ecdhCurve: "X25519:P-256", // EXPECT: js-tls-ecdh-curve
  maxVersion: "TLSv1.2", // EXPECT: js-tls-max-version
};
