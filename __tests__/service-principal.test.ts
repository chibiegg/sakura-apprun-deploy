import { describe, expect, it } from 'vitest';
import { Buffer } from 'node:buffer';
import { createVerify, generateKeyPairSync } from 'node:crypto';
import { createAssertion, TOKEN_ENDPOINT } from '../src/service-principal';
import { normalizePrivateKey } from '../src/actions-configration';

const { privateKey, publicKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const principal = {
  resourceId: '123456789012',
  kid: 'kid-abcdef',
  privateKey,
};

function decodeSegment(segment: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(segment.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
}

describe('createAssertion', () => {
  it('produces a three part JWS', () => {
    expect(createAssertion(principal, 1_700_000_000).split('.')).toHaveLength(3);
  });

  it('sets the header fields required by the manual', () => {
    const [header] = createAssertion(principal, 1_700_000_000).split('.');
    expect(decodeSegment(header)).toEqual({ alg: 'RS256', kid: 'kid-abcdef', typ: 'JWT' });
  });

  it('sets the claims required by the manual', () => {
    const now = 1_700_000_000;
    const [, payload] = createAssertion(principal, now).split('.');
    expect(decodeSegment(payload)).toEqual({
      aud: TOKEN_ENDPOINT,
      exp: now + 300,
      iat: now,
      iss: principal.resourceId,
      sub: principal.resourceId,
    });
  });

  it('expires within five minutes', () => {
    const now = 1_700_000_000;
    const [, payload] = createAssertion(principal, now).split('.');
    const claims = decodeSegment(payload) as { exp: number; iat: number };
    expect(claims.exp - claims.iat).toBeLessThanOrEqual(300);
  });

  it('signs the assertion so the public key can verify it', () => {
    const assertion = createAssertion(principal, 1_700_000_000);
    const [header, payload, signature] = assertion.split('.');
    const verifier = createVerify('RSA-SHA256');
    verifier.update(`${header}.${payload}`);
    verifier.end();
    expect(verifier.verify(publicKey, Buffer.from(signature.replace(/-/g, '+').replace(/_/g, '/'), 'base64'))).toBe(true);
  });

  it('emits base64url without padding', () => {
    expect(createAssertion(principal, 1_700_000_000)).not.toMatch(/[+/=]/);
  });

  it('fails with a clear message when the key is not usable', () => {
    expect(() => createAssertion({ ...principal, privateKey: 'not a key' }, 1)).toThrow(/service principal private key/);
  });
});

describe('normalizePrivateKey', () => {
  it('passes a PEM through unchanged', () => {
    expect(normalizePrivateKey(`  ${privateKey}  `)).toBe(privateKey.trim());
  });

  it('decodes a base64 encoded PEM', () => {
    expect(normalizePrivateKey(Buffer.from(privateKey).toString('base64'))).toBe(privateKey.trim());
  });

  it('rejects anything that is not a private key', () => {
    expect(() => normalizePrivateKey('aGVsbG8=')).toThrow(/PEM private key/);
  });
});
