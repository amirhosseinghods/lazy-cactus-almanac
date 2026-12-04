import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Card, ConfirmDialog, RadioGroup, useToast } from '@nasnet/ui';
import {
  fetchInternetMode,
  setInternetMode,
  type InternetMode,
  type VPNCredentials,
} from '../../../api';
import { SectionHeader } from './SectionHeader';

/**
 * How the home network reaches the internet: the normal lists (foreign sites
 * through the VPN, Iranian sites blocked), every site through the VPN, or
 * every site straight out Starlink with no VPN.
 */
export function InternetModeCard({ creds }: { creds: VPNCredentials | null }) {
  const { t } = useTranslation('vpn');
  const toast = useToast();
  const [mode, setMode] = useState<InternetMode | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!creds) return;
      try {
        setMode((await fetchInternetMode(creds, signal)).mode);
      } catch {
        // Routers without the NasNet routing layout never load, so the card
        // stays hidden; a failed refresh keeps the last state on screen.
      }
    },
    [creds],
  );

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const apply = async (next: InternetMode) => {
    if (!creds || next === mode) return;
    setBusy(true);
    try {
      setMode((await setInternetMode(creds, next)).mode);
      toast.notify({
        title: t(`mode.toast.${next}`),
        tone: next === 'direct' ? 'warning' : 'success',
      });
    } catch {
      toast.notify({ title: t('mode.failed'), description: t('mode.tryAgain'), tone: 'danger' });
      await load();
    } finally {
      setBusy(false);
    }
  };

  if (!mode) return null;

  const options = (['split', 'vpn', 'direct'] as const).map((value) => ({
    value,
    label: t(`mode.${value}.label`),
    description: t(`mode.${value}.description`),
  }));

  return (
    <Card>
      <SectionHeader title={t('mode.title')} description={t('mode.description')} />
      <div style={{ marginTop: 16 }} aria-busy={busy}>
        <RadioGroup
          name="internet-mode"
          ariaLabel={t('mode.title')}
          orientation="column"
          value={mode}
          options={options}
          onChange={(v) => {
            if (busy) return;
            if (v === 'direct') setConfirming(true);
            else apply(v as InternetMode);
          }}
        />
      </div>
      <ConfirmDialog
        open={confirming}
        title={t('mode.confirmTitle')}
        description={t('mode.confirmDescription')}
        confirmLabel={t('mode.confirm')}
        destructive
        onConfirm={() => {
          setConfirming(false);
          apply('direct');
        }}
        onCancel={() => setConfirming(false)}
      />
    </Card>
  );
}
