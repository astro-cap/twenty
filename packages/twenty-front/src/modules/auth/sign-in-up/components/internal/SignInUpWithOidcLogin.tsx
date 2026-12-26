import { useAuth } from '@/auth/hooks/useAuth';
import { StyledSsoButtonContainer } from '@/auth/sign-in-up/components/internal/SignInUpSsoButtonStyles';
import {
  SignInUpStep,
  signInUpStepState,
} from '@/auth/states/signInUpStepState';
import { useAtomStateValue } from '@/ui/utilities/state/jotai/hooks/useAtomStateValue';
import { useLingui } from '@lingui/react/macro';
import { useParams } from 'react-router-dom';
import { MainButton } from 'twenty-ui/components/input';
import { IconLock } from 'twenty-ui/icon';
import { useTheme } from 'twenty-ui/theme';

export const SignInUpWithOidcLogin = ({ label }: { label: string }) => {
  const theme = useTheme();
  const { t } = useLingui();
  const { workspaceInviteHash } = useParams();
  const signInUpStep = useAtomStateValue(signInUpStepState);
  const { signInWithOidcLogin } = useAuth();

  return (
    <StyledSsoButtonContainer>
      <MainButton
        startIcon={<IconLock size={theme.icon.size.md} />}
        onClick={() =>
          signInWithOidcLogin({ workspaceInviteHash, action: 'join-workspace' })
        }
        fullWidth
        variant={signInUpStep === SignInUpStep.Init ? 'solid' : 'outline'}
      >{t`Continue with ${label}`}</MainButton>
    </StyledSsoButtonContainer>
  );
};
