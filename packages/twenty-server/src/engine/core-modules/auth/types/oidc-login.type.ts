import { type SocialSsoSignInUpActionType } from 'src/engine/core-modules/auth/types/sign-in-up.type';

// Kept in the server-side session between the redirect to the identity provider and the callback.
export type OidcLoginTransaction = {
  state: string;
  nonce: string;
  codeVerifier: string;
  createdAt: number;
  action: SocialSsoSignInUpActionType;
  workspaceId?: string;
  workspaceInviteHash?: string;
  returnToPath?: string;
};

export type OidcLoginProfile = {
  email: string;
  firstName?: string;
  lastName?: string;
};
