import { useEffect, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge, Button, Card, Input, Select, useToast } from '@nasnet/ui';
import {
  addLoginBypass,
  ApiError,
  fetchDhcpLeases,
  fetchLoginBypass,
  isAbortError,
  removeLoginBypass,
  setLoginBypassRoute,
  type DeviceRoute,
  type DhcpLease,
  type LoginBypassState,
  type VPNCredentials,
} from '../../../api';
import { SectionHeader } from './SectionHeader';

/**
 * Devices that go online without the Wi-Fi login page (login.wifi): game
 * consoles, TVs and other devices that cannot open it. Pick one from the
 * devices on the network or type its MAC address.
 */
export function LoginBypassCard({ creds }: { creds: VPNCredentials | null }) {
  const { t } = useTranslation('vpn');
  const toast = useToast();
  const [state, setState] = useState<LoginBypassState | null>(null);
  const [leases, setLeases] = useState<DhcpLease[]>([]);
  const [mac, setMac] = useState('');
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!creds) return;
    const controller = new AbortController();
    fetchLoginBypass(creds, controller.signal)
      .then(setState)
      .catch((err) => {
        if (!isAbortError(err)) setState(null);
      });
    // Only used to name devices and offer a pick list; the card works without it.
    fetchDhcpLeases(creds, controller.signal)
      .then(setLeases)
      .catch(() => {});
    return () => controller.abort();
  }, [creds]);

  if (!state || !creds) return null;

  const leaseFor = (m: string) =>
    leases.find((l) => l.macAddress.toUpperCase() === m.toUpperCase());
  const bypassed = new Set(state.devices.map((d) => d.macAddress.toUpperCase()));
  const pickable = leases
    .filter((l) => l.macAddress && !bypassed.has(l.macAddress.toUpperCase()))
    .map((l) => ({
      value: l.macAddress,
      label: `${l.hostName || l.comment || l.macAddress} (${l.address})`,
    }));

  const routeOptions = (['home', 'vpn', 'direct'] as const).map((value) => ({
    value,
    label: t(`loginBypass.route.${value}`),
  }));

  const run = async (action: () => Promise<LoginBypassState>, done: string) => {
    setBusy(true);
    try {
      setState(await action());
      toast.notify({ title: done, tone: 'success' });
      return true;
    } catch (err) {
      toast.notify({
        title: t('loginBypass.failed'),
        // The server's message is English; say it in the page's language.
        description:
          err instanceof ApiError && err.status === 400
            ? t('loginBypass.badMac')
            : t('loginBypass.tryAgain'),
        tone: 'danger',
      });
      return false;
    } finally {
      setBusy(false);
    }
  };

  const onAdd = async (e: FormEvent) => {
    e.preventDefault();
    const label = name.trim() || mac.trim();
    if (
      await run(
        () => addLoginBypass(creds, mac.trim(), name.trim()),
        t('loginBypass.added', { name: label }),
      )
    ) {
      setMac('');
      setName('');
    }
  };

  return (
    <Card>
      <SectionHeader title={t('loginBypass.title')} description={t('loginBypass.description')} />
      {!state.loginPage ? (
        <span style={{ display: 'block', marginTop: 12, opacity: 0.8 }}>
          {t('loginBypass.noLoginPage')}
        </span>
      ) : null}
      <div style={{ display: 'grid', gap: 8, marginTop: 16 }}>
        {state.devices.length === 0 ? (
          <span style={{ opacity: 0.7 }}>{t('loginBypass.empty')}</span>
        ) : (
          state.devices.map((d) => {
            const lease = leaseFor(d.macAddress);
            return (
              <div
                key={d.id}
                style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}
              >
                <span style={{ flex: 1, minWidth: 180, display: 'grid', gap: 2 }}>
                  <strong>{d.name || lease?.hostName || t('loginBypass.unnamed')}</strong>
                  {/* The line follows the page direction; only the address itself reads left to right. */}
                  <span style={{ fontFamily: 'monospace', opacity: 0.8 }}>
                    <bdi dir="ltr">
                      {d.macAddress}
                      {lease?.address ? ` · ${lease.address}` : ''}
                    </bdi>
                  </span>
                </span>
                <div style={{ flex: '0 1 220px', minWidth: 180 }}>
                  <Select
                    value={d.route}
                    options={routeOptions}
                    aria-label={`${t('loginBypass.route.label')}: ${d.name || d.macAddress}`}
                    disabled={busy}
                    onChange={(v) =>
                      run(
                        () => setLoginBypassRoute(creds, d.id, v as DeviceRoute),
                        t('loginBypass.route.changed', { name: d.name || d.macAddress }),
                      )
                    }
                  />
                </div>
                {lease?.status === 'bound' ? (
                  <Badge tone="success">{t('loginBypass.online')}</Badge>
                ) : (
                  <Badge tone="neutral">{t('loginBypass.offline')}</Badge>
                )}
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={busy}
                  aria-label={`${t('loginBypass.remove')}: ${d.name || d.macAddress}`}
                  onClick={() =>
                    run(
                      () => removeLoginBypass(creds, d.id),
                      t('loginBypass.removed', { name: d.name || d.macAddress }),
                    )
                  }
                >
                  {t('loginBypass.remove')}
                </Button>
              </div>
            );
          })
        )}
        {state.devices.length > 0 ? (
          <span style={{ opacity: 0.7, fontSize: '0.875em' }}>{t('loginBypass.route.hint')}</span>
        ) : null}
      </div>
      <form onSubmit={onAdd} style={{ display: 'grid', gap: 8, marginTop: 20 }}>
        <strong>{t('loginBypass.addTitle')}</strong>
        {pickable.length > 0 ? (
          <Select
            searchable
            value=""
            options={pickable}
            placeholder={t('loginBypass.pick')}
            aria-label={t('loginBypass.pick')}
            disabled={busy}
            onChange={(v) => {
              setMac(v);
              const l = leaseFor(v);
              setName(l?.hostName || l?.comment || '');
            }}
          />
        ) : null}
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          <Input
            value={mac}
            onChange={(e) => setMac(e.target.value)}
            placeholder="AA:BB:CC:DD:EE:FF"
            aria-label={t('loginBypass.mac')}
            autoComplete="off"
            dir="ltr"
            style={{ flex: '1 1 180px' }}
          />
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('loginBypass.namePlaceholder')}
            aria-label={t('loginBypass.name')}
            autoComplete="off"
            style={{ flex: '1 1 140px' }}
          />
          <Button type="submit" disabled={busy || !mac.trim()}>
            {t('loginBypass.add')}
          </Button>
        </div>
      </form>
    </Card>
  );
}
