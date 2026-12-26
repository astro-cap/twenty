import { Injectable } from '@nestjs/common';

import { type Client, generators, Issuer } from 'openid-client';

import {
  AuthException,
  AuthExceptionCode,
} from 'src/engine/core-modules/auth/auth.exception';
import {
  type OidcLoginProfile,
  type OidcLoginTransaction,
} from 'src/engine/core-modules/auth/types/oidc-login.type';
import { TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';

const TRANSACTION_MAX_AGE_MS = 10 * 60 * 1000;

type TransactionContext = Omit<
  OidcLoginTransaction,
  'state' | 'nonce' | 'codeVerifier' | 'createdAt'
>;

@Injectable()
export class OidcLoginService {
  private clientPromise?: Promise<Client>;

  constructor(private readonly twentyConfigService: TwentyConfigService) {}

  assertEnabled(): void {
    if (!this.twentyConfigService.get('AUTH_OIDC_LOGIN_ENABLED')) {
      throw new AuthException(
        'OIDC login is not enabled',
        AuthExceptionCode.OAUTH_ACCESS_DENIED,
      );
    }
  }

  async start(
    context: TransactionContext,
  ): Promise<{ url: string; transaction: OidcLoginTransaction }> {
    const client = await this.getClient();
    const transaction: OidcLoginTransaction = {
      ...context,
      state: generators.state(),
      nonce: generators.nonce(),
      codeVerifier: generators.codeVerifier(),
      createdAt: Date.now(),
    };

    const url = client.authorizationUrl({
      scope: 'openid email profile',
      state: transaction.state,
      nonce: transaction.nonce,
      code_challenge: generators.codeChallenge(transaction.codeVerifier),
      code_challenge_method: 'S256',
    });

    return { url, transaction };
  }

  async finish(
    query: Record<string, unknown>,
    transaction: OidcLoginTransaction | undefined,
  ): Promise<OidcLoginProfile> {
    if (
      !transaction ||
      Date.now() - transaction.createdAt > TRANSACTION_MAX_AGE_MS
    ) {
      throw new AuthException(
        'The sign-in has expired, please try again',
        AuthExceptionCode.OAUTH_ACCESS_DENIED,
      );
    }

    const client = await this.getClient();
    const parameters = Object.fromEntries(
      Object.entries(query).filter(([, value]) => typeof value === 'string'),
    );

    // Checks state, nonce, PKCE, issuer, audience, expiry and the ID token's signature.
    const tokenSet = await client.callback(
      this.twentyConfigService.get('AUTH_OIDC_LOGIN_CALLBACK_URL'),
      parameters,
      {
        state: transaction.state,
        nonce: transaction.nonce,
        code_verifier: transaction.codeVerifier,
        response_type: 'code',
      },
    );

    const idTokenClaims = tokenSet.claims();
    // The address picks the account, so it and its verification must come from the same answer.
    // userinfo() rejects an answer whose subject differs from the ID token's.
    const claims =
      typeof idTokenClaims.email === 'string' &&
      idTokenClaims.email_verified !== undefined
        ? idTokenClaims
        : await client.userinfo(tokenSet);

    if (
      typeof claims.email !== 'string' ||
      !claims.email.includes('@') ||
      claims.email_verified !== true
    ) {
      throw new AuthException(
        'The identity provider sent no verified email address',
        AuthExceptionCode.INVALID_INPUT,
      );
    }

    return {
      email: claims.email.trim(),
      firstName: claims.given_name ?? claims.name,
      lastName: claims.family_name,
    };
  }

  private getClient(): Promise<Client> {
    this.clientPromise ??= this.discoverClient().catch((error) => {
      // A failed discovery must not be remembered, or one outage would block sign-in until a restart.
      this.clientPromise = undefined;
      throw error;
    });

    return this.clientPromise;
  }

  private async discoverClient(): Promise<Client> {
    const issuer = await Issuer.discover(
      this.twentyConfigService.get('AUTH_OIDC_LOGIN_ISSUER_URL'),
    );

    return new issuer.Client({
      client_id: this.twentyConfigService.get('AUTH_OIDC_LOGIN_CLIENT_ID'),
      client_secret: this.twentyConfigService.get(
        'AUTH_OIDC_LOGIN_CLIENT_SECRET',
      ),
      redirect_uris: [
        this.twentyConfigService.get('AUTH_OIDC_LOGIN_CALLBACK_URL'),
      ],
      response_types: ['code'],
    });
  }
}
