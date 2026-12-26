import {
  Controller,
  Get,
  Query,
  Req,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';

import { type Request, type Response } from 'express';
import { ApiPath, AppPath } from 'twenty-shared/types';

import { AuthRestApiExceptionFilter } from 'src/engine/core-modules/auth/filters/auth-rest-api-exception.filter';
import { AuthService } from 'src/engine/core-modules/auth/services/auth.service';
import { OidcLoginService } from 'src/engine/core-modules/auth/services/oidc-login.service';
import { type OidcLoginTransaction } from 'src/engine/core-modules/auth/types/oidc-login.type';
import { GuardRedirectService } from 'src/engine/core-modules/guard-redirect/services/guard-redirect.service';
import { TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';
import { AuthProviderEnum } from 'src/engine/core-modules/workspace/types/workspace.type';
import { NoPermissionGuard } from 'src/engine/guards/no-permission.guard';
import { PublicEndpointGuard } from 'src/engine/guards/public-endpoint.guard';

type OidcLoginRequest = Request & {
  session: { oidcLogin?: OidcLoginTransaction };
};

const asString = (value: unknown) =>
  typeof value === 'string' && value !== '' ? value : undefined;

@Controller(`${ApiPath.Auth}/oidc-login`)
@UseFilters(AuthRestApiExceptionFilter)
export class OidcLoginController {
  constructor(
    private readonly authService: AuthService,
    private readonly oidcLoginService: OidcLoginService,
    private readonly guardRedirectService: GuardRedirectService,
    private readonly twentyConfigService: TwentyConfigService,
  ) {}

  @Get()
  @UseGuards(PublicEndpointGuard, NoPermissionGuard)
  async start(
    @Query() query: Record<string, unknown>,
    @Req() request: OidcLoginRequest,
    @Res() response: Response,
  ) {
    return this.redirectOnError(response, async () => {
      this.oidcLoginService.assertEnabled();

      const { url, transaction } = await this.oidcLoginService.start({
        // Creating a workspace stays with the other sign-in methods.
        action:
          query.action === 'join-workspace'
            ? 'join-workspace'
            : 'list-available-workspaces',
        workspaceId: asString(query.workspaceId),
        workspaceInviteHash: asString(query.workspaceInviteHash),
        returnToPath: asString(query.returnToPath),
      });

      request.session.oidcLogin = transaction;

      return url;
    });
  }

  @Get('redirect')
  @UseGuards(PublicEndpointGuard, NoPermissionGuard)
  async finish(
    @Query() query: Record<string, unknown>,
    @Req() request: OidcLoginRequest,
    @Res() response: Response,
  ) {
    return this.redirectOnError(response, async () => {
      this.oidcLoginService.assertEnabled();

      const transaction = request.session.oidcLogin;

      // Single use, also when the sign-in fails.
      delete request.session.oidcLogin;

      const profile = await this.oidcLoginService.finish(query, transaction);

      return this.authService.signInUpWithSocialSso(
        {
          ...profile,
          picture: null,
          action: transaction?.action ?? 'list-available-workspaces',
          workspaceId: transaction?.workspaceId,
          workspaceInviteHash: transaction?.workspaceInviteHash,
          returnToPath: transaction?.returnToPath,
        },
        AuthProviderEnum.SSO,
      );
    });
  }

  private async redirectOnError(
    response: Response,
    getUrl: () => Promise<string>,
  ) {
    let url: string;

    try {
      url = await getUrl();
    } catch (error) {
      url = this.guardRedirectService.getRedirectErrorUrlAndCaptureExceptions({
        error: error as Error,
        workspace: {
          subdomain: this.twentyConfigService.get('DEFAULT_SUBDOMAIN'),
          customDomain: null,
        },
        pathname: AppPath.Verify,
      });
    }

    return response.redirect(url);
  }
}
