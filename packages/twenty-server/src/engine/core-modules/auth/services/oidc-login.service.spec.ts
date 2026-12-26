import { generateKeyPairSync, type KeyPairKeyObjectResult } from 'crypto';
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'http';
import { type AddressInfo } from 'net';

import { sign } from 'jsonwebtoken';

import { OidcLoginService } from 'src/engine/core-modules/auth/services/oidc-login.service';
import { type TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';

const CALLBACK = 'https://crm.example.com/auth/oidc-login/redirect';

describe('OidcLoginService', () => {
  let server: Server;
  let issuer: string;
  let keys: KeyPairKeyObjectResult;
  let tokenRequest: URLSearchParams;
  let claims: Record<string, unknown>;
  let userinfo: Record<string, unknown>;
  let discoveryFails = false;
  let service: OidcLoginService;

  beforeAll(async () => {
    keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const answer = async (
      request: IncomingMessage,
      response: ServerResponse,
    ) => {
      const send = (body: unknown, status = 200) => {
        response.writeHead(status, { 'content-type': 'application/json' });
        response.end(JSON.stringify(body));
      };

      if (request.url === '/.well-known/openid-configuration') {
        return discoveryFails
          ? send({}, 503)
          : send({
              issuer,
              authorization_endpoint: `${issuer}/authorize`,
              token_endpoint: `${issuer}/token`,
              userinfo_endpoint: `${issuer}/userinfo`,
              jwks_uri: `${issuer}/jwks`,
            });
      }
      if (request.url === '/jwks') {
        return send({
          keys: [{ ...keys.publicKey.export({ format: 'jwk' }), alg: 'RS256' }],
        });
      }
      if (request.url === '/userinfo') {
        return send({ sub: 'user-1', ...userinfo });
      }

      let body = '';

      for await (const chunk of request) {
        body += chunk;
      }
      tokenRequest = new URLSearchParams(body);

      return send({
        access_token: 'access',
        token_type: 'Bearer',
        id_token: sign(claims, keys.privateKey, {
          algorithm: 'RS256',
          issuer,
          audience: 'client',
          subject: 'user-1',
          expiresIn: '5m',
        }),
      });
    };

    server = createServer((request, response) => {
      void answer(request, response);
    });
    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve),
    );
    issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(() => new Promise((resolve) => server.close(resolve)));

  beforeEach(() => {
    discoveryFails = false;
    userinfo = { email: 'from-userinfo@example.com', email_verified: true };
    const config: Record<string, unknown> = {
      AUTH_OIDC_LOGIN_ENABLED: true,
      AUTH_OIDC_LOGIN_ISSUER_URL: issuer,
      AUTH_OIDC_LOGIN_CLIENT_ID: 'client',
      AUTH_OIDC_LOGIN_CLIENT_SECRET: 'secret',
      AUTH_OIDC_LOGIN_CALLBACK_URL: CALLBACK,
    };

    service = new OidcLoginService({
      get: (key: string) => config[key],
    } as unknown as TwentyConfigService);
  });

  const start = async (extraClaims: Record<string, unknown> = {}) => {
    const { url, transaction } = await service.start({
      action: 'join-workspace',
      workspaceId: 'workspace-1',
    });

    claims = { nonce: transaction.nonce, ...extraClaims };

    return { url: new URL(url), transaction };
  };

  it('should send state, nonce and a PKCE challenge, never the verifier', async () => {
    const { url, transaction } = await start();

    expect(url.searchParams.get('state')).toBe(transaction.state);
    expect(url.searchParams.get('nonce')).toBe(transaction.nonce);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('redirect_uri')).toBe(CALLBACK);
    expect(url.toString()).not.toContain(transaction.codeVerifier);
  });

  it('should return the profile and send the PKCE verifier', async () => {
    const { transaction } = await start({
      email: 'li@example.com',
      email_verified: true,
      given_name: 'Li',
    });

    await expect(
      service.finish({ code: 'c', state: transaction.state }, transaction),
    ).resolves.toEqual({
      email: 'li@example.com',
      firstName: 'Li',
      lastName: undefined,
    });
    expect(tokenRequest.get('code_verifier')).toBe(transaction.codeVerifier);
  });

  it('should ask userinfo when the ID token has no email', async () => {
    const { transaction } = await start();

    await expect(
      service.finish({ code: 'c', state: transaction.state }, transaction),
    ).resolves.toMatchObject({ email: 'from-userinfo@example.com' });
  });

  it('should reject an unverified email', async () => {
    const { transaction } = await start({
      email: 'li@example.com',
      email_verified: false,
    });

    await expect(
      service.finish({ code: 'c', state: transaction.state }, transaction),
    ).rejects.toThrow('no verified email');
  });

  it('should not combine an address and its verification from two answers', async () => {
    const { transaction } = await start({ email: 'li@example.com' });

    await expect(
      service.finish({ code: 'c', state: transaction.state }, transaction),
    ).resolves.toMatchObject({ email: 'from-userinfo@example.com' });
  });

  it.each([
    ['the ID token', { email: 'li@example.com' }, {}],
    ['userinfo', {}, { email: 'li@example.com' }],
    ['both', { email: 'li@example.com' }, { email: 'li@example.com' }],
  ])(
    'should reject an email without email_verified in %s',
    async (_source, idTokenClaims, userinfoClaims) => {
      const { transaction } = await start(idTokenClaims);

      userinfo = userinfoClaims;
      await expect(
        service.finish({ code: 'c', state: transaction.state }, transaction),
      ).rejects.toThrow('no verified email');
    },
  );

  it('should reject a verification that is not the boolean true', async () => {
    const { transaction } = await start({
      email: 'li@example.com',
      email_verified: 'true',
    });

    await expect(
      service.finish({ code: 'c', state: transaction.state }, transaction),
    ).rejects.toThrow('no verified email');
  });

  it('should reject a foreign state', async () => {
    const { transaction } = await start({ email: 'li@example.com' });

    await expect(
      service.finish({ code: 'c', state: 'other' }, transaction),
    ).rejects.toThrow('state mismatch');
  });

  it('should reject a foreign nonce', async () => {
    const { transaction } = await start({
      email: 'li@example.com',
      nonce: 'other',
    });

    await expect(
      service.finish({ code: 'c', state: transaction.state }, transaction),
    ).rejects.toThrow('nonce mismatch');
  });

  it('should reject a missing or expired transaction', async () => {
    const { transaction } = await start({ email: 'li@example.com' });
    const query = { code: 'c', state: transaction.state };

    await expect(service.finish(query, undefined)).rejects.toThrow('expired');
    await expect(
      service.finish(query, {
        ...transaction,
        createdAt: Date.now() - 660_000,
      }),
    ).rejects.toThrow('expired');
  });

  it('should discover the provider again after a failure', async () => {
    discoveryFails = true;
    await expect(start()).rejects.toThrow();
    discoveryFails = false;
    await expect(start()).resolves.toBeDefined();
  });
});
