import { useCallback, useMemo, useRef, useState } from "react";
import { Text } from "react-native";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRpc, type PluginSurfaceProps } from "@getpaseo/plugin/client";
import {
  SettingsAction,
  SettingsCard,
  SettingsInput,
  SettingsRow,
  SettingsSection,
  type SettingsInputHandle,
} from "@getpaseo/plugin/client/ui";
import {
  pairRpc,
  statusRpc,
  trustDeviceRpc,
  unpairRpc,
  type ControlResult,
  type VaultdStatus,
} from "../shared/contracts";
import {
  NOT_RUNNING_HINT,
  canPair,
  canUnpair,
  describeError,
  describeLastError,
  describeState,
  describeTime,
} from "../shared/describe";

const STATUS_KEY = ["vault", "status"] as const;
const REFRESH_MS = 5_000;

function Status({ status }: { status: VaultdStatus }) {
  return (
    <SettingsCard>
      <SettingsRow label="State" hint={describeState(status)} />
      {status.name ? <SettingsRow label="Receiver name" hint={status.name} /> : null}
      {status.hub ? <SettingsRow label="Hub" hint={status.hub} /> : null}
      {status.fingerprint ? (
        <SettingsRow label="Key fingerprint" hint={`${status.fingerprint}. Compare it with the vault screen.`} />
      ) : null}
      {status.last_error ? <SettingsRow label="Last problem" hint={describeLastError(status.last_error)} /> : null}
      {status.version ? <SettingsRow label="vaultd version" hint={status.version} /> : null}
    </SettingsCard>
  );
}

function Devices({ status, onTrust, busy }: { status: VaultdStatus; onTrust: (fp: string) => void; busy: boolean }) {
  const trust = useCallback(() => {
    onTrust(status.refused_device);
  }, [onTrust, status.refused_device]);
  if (status.device_fingerprints.length === 0 && !status.refused_device) return null;
  return (
    <SettingsSection title="Phone keys">
      <SettingsCard>
        {status.device_fingerprints.map((fp) => (
          <SettingsRow key={fp} label="Trusted device" hint={fp} />
        ))}
        {status.refused_device ? (
          <SettingsAction
            label="Refused device"
            hint={`${status.refused_device}. Compare it with the fingerprint in the iPhone app.`}
            actionLabel="Trust this device"
            disabled={busy}
            onPress={trust}
          />
        ) : null}
      </SettingsCard>
    </SettingsSection>
  );
}

function PairForm({ onPair, busy }: { onPair: (hub: string, name: string, code: string) => void; busy: boolean }) {
  const hub = useRef("");
  const name = useRef("");
  const code = useRef("");
  const codeField = useRef<SettingsInputHandle>(null);
  const setHub = useCallback((t: string) => {
    hub.current = t;
  }, []);
  const setName = useCallback((t: string) => {
    name.current = t;
  }, []);
  const setCode = useCallback((t: string) => {
    code.current = t;
  }, []);
  const press = useCallback(() => {
    onPair(hub.current, name.current, code.current);
    // The code works once: never keep it in the field, whatever the answer.
    code.current = "";
    codeField.current?.replaceText("");
  }, [onPair]);
  return (
    <SettingsSection title="Pair this Mac">
      <SettingsCard>
        <SettingsInput
          label="Hub"
          hint="The address of your hub, as the vault screen shows it."
          placeholder="https://hub.example.com"
          onChangeText={setHub}
          disabled={busy}
        />
        <SettingsInput
          label="Name"
          hint="Lower case letters, digits and dashes, for example mac."
          placeholder="mac"
          onChangeText={setName}
          disabled={busy}
        />
        <SettingsInput
          ref={codeField}
          label="Code"
          hint="The pairing code from the vault screen. It works once."
          placeholder="XXXXX-XXXXX"
          onChangeText={setCode}
          disabled={busy}
        />
        <SettingsAction label="Pair" actionLabel="Pair" disabled={busy} onPress={press} />
      </SettingsCard>
    </SettingsSection>
  );
}

export function VaultSettings({ theme }: PluginSurfaceProps) {
  const queryClient = useQueryClient();
  const status = useRpc(statusRpc);
  const pair = useRpc(pairRpc);
  const unpair = useRpc(unpairRpc);
  const trust = useRpc(trustDeviceRpc);
  const [message, setMessage] = useState<string | null>(null);
  const textStyle = useMemo(() => ({ color: theme.colors.foreground }), [theme]);

  const query = useQuery({
    queryKey: STATUS_KEY,
    queryFn: () => status({}),
    refetchInterval: REFRESH_MS,
  });

  const act = useMutation({
    mutationFn: async (run: () => Promise<ControlResult>) => run(),
    onSuccess: (result) => {
      setMessage(result.error ? describeError(result.error) : null);
      void queryClient.invalidateQueries({ queryKey: STATUS_KEY });
    },
    onError: () => {
      setMessage("The plugin could not reach Paseo's daemon.");
    },
  });
  const { mutate } = act;

  const onPair = useCallback(
    (hub: string, name: string, code: string) => {
      mutate(() => pair({ hub, name, code }));
    },
    [mutate, pair],
  );
  const onUnpair = useCallback(() => {
    mutate(() => unpair({}));
  }, [mutate, unpair]);
  const onTrust = useCallback(
    (fingerprint: string) => {
      mutate(() => trust({ fingerprint }));
    },
    [mutate, trust],
  );

  if (query.isPending) return <Text style={textStyle}>Loading the vaultd status…</Text>;
  const result = query.data;
  if (!result) return <Text style={textStyle}>The plugin could not reach Paseo's daemon.</Text>;

  const busy = act.isPending;
  const s = result.status;
  return (
    <>
      <SettingsSection title="vaultd">
        {!result.running ? (
          <SettingsCard>
            <SettingsRow label="vaultd is not running" hint={NOT_RUNNING_HINT} />
          </SettingsCard>
        ) : s ? (
          <Status status={s} />
        ) : (
          <SettingsCard>
            <SettingsRow label="No status" hint={describeError(result.error ?? "bad_answer")} />
          </SettingsCard>
        )}
        {message ? (
          <Text accessibilityRole="alert" style={textStyle}>
            {message}
          </Text>
        ) : null}
      </SettingsSection>
      {s ? <Devices status={s} onTrust={onTrust} busy={busy} /> : null}
      {s && canPair(s) ? <PairForm onPair={onPair} busy={busy} /> : null}
      {s && canUnpair(s) ? (
        <SettingsSection title="Pairing">
          <SettingsCard>
            <SettingsAction
              label="Unpair"
              hint="Tells vault and forgets the pairing on this Mac."
              actionLabel="Unpair"
              disabled={busy}
              onPress={onUnpair}
            />
          </SettingsCard>
        </SettingsSection>
      ) : null}
      {s && s.recent.length > 0 ? (
        <SettingsSection title="Recent logins">
          <SettingsCard>
            {s.recent.map((f) => (
              <SettingsRow key={`${f.req}-${f.at}`} label={f.outcome} hint={`${describeTime(f.at)}  ${f.req}`} />
            ))}
          </SettingsCard>
        </SettingsSection>
      ) : null}
    </>
  );
}
