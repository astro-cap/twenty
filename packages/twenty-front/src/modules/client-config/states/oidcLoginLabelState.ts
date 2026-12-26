import { createAtomState } from '@/ui/utilities/state/jotai/utils/createAtomState';

export const oidcLoginLabelState = createAtomState<string | undefined>({
  key: 'oidcLoginLabelState',
  defaultValue: undefined,
});
