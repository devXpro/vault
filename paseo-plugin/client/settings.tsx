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
  forgetDeviceRpc,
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
  confirmsFingerprint,
  describeError,
  describeLastError,
  describeState,
  describeTime,
  refusedHint,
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

function Devices({
  status,
  onTrust,
  onForget,
  onMismatch,
  busy,
}: {
  status: VaultdStatus;
  onTrust: (fp: string, replace: boolean) => void;
  onForget: (fp: string) => void;
  onMismatch: () => void;
  busy: boolean;
}) {
  const typed = useRef("");
  const field = useRef<SettingsInputHandle>(null);
  const setTyped = useCallback((t: string) => {
    typed.current = t;
  }, []);
  const decide = useCallback(
    (replace: boolean) => {
      // A tap alone never trusts a device: the person types the start of the fingerprint the app shows.
      if (!confirmsFingerprint(typed.current, status.refused_device)) {
        onMismatch();
        return;
      }
      onTrust(status.refused_device, replace);
      typed.current = "";
      field.current?.replaceText("");
    },
    [onTrust, onMismatch, status.refused_device],
  );
  const replace = useCallback(() => {
    decide(true);
  }, [decide]);
  const add = useCallback(() => {
    decide(false);
  }, [decide]);
  if (status.device_fingerprints.length === 0 && !status.refused_device && status.expected_devices.length === 0) {
    return null;
  }
  return (
    <SettingsSection title="Phone keys">
      <SettingsCard>
        {status.expected_devices.map((fp) => (
          <SettingsRow key={`x-${fp}`} label="Expected phone" hint={`${fp}. Only this phone's first login is trusted.`} />
        ))}
        {status.device_fingerprints.map((fp) =>
          status.unconfirmed_devices.includes(fp) ? (
            <SettingsAction
              key={fp}
              label="Trusted on first use, not confirmed"
              hint={`${fp}. Confirm it only if the iPhone app shows the same fingerprint; otherwise forget it.`}
              actionLabel="Confirm"
              disabled={busy}
              onPress={() => {
                onTrust(fp, false);
              }}
            />
          ) : (
            <SettingsAction
              key={fp}
              label="Trusted device"
              hint={fp}
              actionLabel="Forget"
              disabled={busy}
              onPress={() => {
                onForget(fp);
              }}
            />
          ),
        )}
        {status.refused_device ? (
          <>
            <SettingsInput
              ref={field}
              label="Refused device"
              hint={`${refusedHint(status)} Type its first four characters to trust it.`}
              placeholder="ABCD"
              onChangeText={setTyped}
              disabled={busy}
            />
            <SettingsAction
              label="Replace the trusted devices"
              hint="This phone only: the trusted devices above are forgotten."
              actionLabel="Replace"
              disabled={busy}
              onPress={replace}
            />
            <SettingsAction
              label="Add as another phone"
              hint="Both are your phones."
              actionLabel="Add"
              disabled={busy}
              onPress={add}
            />
          </>
        ) : null}
      </SettingsCard>
    </SettingsSection>
  );
}

function PairForm({
  onPair,
  busy,
}: {
  onPair: (hub: string, name: string, code: string, device: string) => void;
  busy: boolean;
}) {
  const device = useRef("");
  const setDevice = useCallback((t: string) => {
    device.current = t;
  }, []);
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
    onPair(hub.current, name.current, code.current, device.current);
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
        <SettingsInput
          label="Phone fingerprint"
          hint="Optional: the fingerprint the iPhone app shows for itself. Then only that phone's first login is trusted."
          placeholder="ABCD EFGH IJKL MNOP"
          onChangeText={setDevice}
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
  const forget = useRpc(forgetDeviceRpc);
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
    (hub: string, name: string, code: string, device: string) => {
      mutate(() => pair(device.trim() ? { hub, name, code, device } : { hub, name, code }));
    },
    [mutate, pair],
  );
  const onUnpair = useCallback(() => {
    mutate(() => unpair({}));
  }, [mutate, unpair]);
  const onTrust = useCallback(
    (fingerprint: string, replace: boolean) => {
      mutate(() => trust(replace ? { fingerprint, replace } : { fingerprint }));
    },
    [mutate, trust],
  );
  const onForget = useCallback(
    (fingerprint: string) => {
      mutate(() => forget({ fingerprint }));
    },
    [mutate, forget],
  );
  const onMismatch = useCallback(() => {
    setMessage(describeError("mismatch"));
  }, []);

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
      {s ? (
        <Devices status={s} onTrust={onTrust} onForget={onForget} onMismatch={onMismatch} busy={busy} />
      ) : null}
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
