import { type Response } from 'express';

import { OidcLoginController } from 'src/engine/core-modules/auth/controllers/oidc-login.controller';
import { type AuthService } from 'src/engine/core-modules/auth/services/auth.service';
import { type OidcLoginService } from 'src/engine/core-modules/auth/services/oidc-login.service';
import { type GuardRedirectService } from 'src/engine/core-modules/guard-redirect/services/guard-redirect.service';
import { type TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';
import { AuthProviderEnum } from 'src/engine/core-modules/workspace/types/workspace.type';

type OidcLoginRequest = Parameters<OidcLoginController['start']>[1];

describe('OidcLoginController', () => {
  const transaction = {
    state: 's',
    nonce: 'n',
    codeVerifier: 'v',
    createdAt: 1,
    action: 'join-workspace' as const,
    workspaceId: 'workspace-1',
  };
  const signInUpWithSocialSso = jest.fn();
  const assertEnabled = jest.fn();
  const start = jest.fn();
  const finish = jest.fn();
  const redirect = jest.fn();
  const response = { redirect } as unknown as Response;
  const request = (oidcLogin?: typeof transaction) =>
    ({ session: { oidcLogin } }) as unknown as OidcLoginRequest;

  const controller = new OidcLoginController(
    { signInUpWithSocialSso } as unknown as AuthService,
    { assertEnabled, start, finish } as unknown as OidcLoginService,
    {
      getRedirectErrorUrlAndCaptureExceptions: () => '/error',
    } as unknown as GuardRedirectService,
    { get: () => 'app' } as unknown as TwentyConfigService,
  );

  beforeEach(() => jest.resetAllMocks());

  it('should keep the transaction in the session and redirect', async () => {
    const req = request();

    start.mockResolvedValue({ url: 'https://idp/authorize', transaction });
    await controller.start(
      {
        action: 'create-new-workspace',
        workspaceId: 'workspace-1',
        workspaceInviteHash: ['a', 'b'],
      },
      req,
      response,
    );

    expect(start).toHaveBeenCalledWith({
      action: 'list-available-workspaces',
      workspaceId: 'workspace-1',
      workspaceInviteHash: undefined,
      returnToPath: undefined,
    });
    expect(req.session.oidcLogin).toBe(transaction);
    expect(redirect).toHaveBeenCalledWith('https://idp/authorize');
  });

  it('should take the workspace from the session, not from the callback', async () => {
    const req = request(transaction);

    finish.mockResolvedValue({ email: 'li@example.com' });
    signInUpWithSocialSso.mockResolvedValue('/signed-in');
    await controller.finish({ workspaceId: 'other' }, req, response);

    expect(signInUpWithSocialSso).toHaveBeenCalledWith(
      expect.objectContaining({
        email: 'li@example.com',
        workspaceId: 'workspace-1',
      }),
      AuthProviderEnum.SSO,
    );
    expect(req.session.oidcLogin).toBeUndefined();
    expect(redirect).toHaveBeenCalledWith('/signed-in');
  });

  it('should use up the transaction when the sign-in fails', async () => {
    const req = request(transaction);

    finish.mockRejectedValue(new Error('state mismatch'));
    await controller.finish({}, req, response);

    expect(req.session.oidcLogin).toBeUndefined();
    expect(signInUpWithSocialSso).not.toHaveBeenCalled();
    expect(redirect).toHaveBeenCalledWith('/error');
  });

  it('should do nothing while the login is switched off', async () => {
    assertEnabled.mockImplementation(() => {
      throw new Error('not enabled');
    });
    await controller.start({}, request(), response);
    await controller.finish({}, request(transaction), response);

    expect(start).not.toHaveBeenCalled();
    expect(finish).not.toHaveBeenCalled();
    expect(redirect.mock.calls).toEqual([['/error'], ['/error']]);
  });
});
