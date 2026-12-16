// The settings screen (PLAN section 10, "The plugin screen"): one compact card per state, one main button, a
// problem as one sentence with its fix. No name, code or fingerprint fields: the Mac names itself, the phone scans.
import { useCallback, useEffect, useMemo, useState } from "react";
import { Image, Text, View } from "react-native";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRpc, useTranslation, type PluginSurfaceProps } from "@getpaseo/plugin/client";
import { SettingsAction, SettingsCard, SettingsInput, SettingsRow, SettingsSection } from "@getpaseo/plugin/client/ui";
import {
  installCltRpc,
  pairCancelRpc,
  pairRpc,
  rebuildRpc,
  statusRpc,
  unpairRpc,
  type ControlResult,
  type Pairing,
  type PluginStatus,
} from "../shared/contracts";
import {
  ERRORS,
  FAILS,
  OUTCOMES,
  PROBLEMS,
  clock,
  groupCode,
  keyOf,
  secondsLeft,
  timeOf,
  viewOf,
  type View as ScreenView,
} from "../shared/view";
import { messages } from "./i18n";
import type { en } from "./i18n/en";

const STATUS_KEY = ["vault", "status"] as const;
const SLOW_MS = 5_000;
const FAST_MS = 1_500;

type T = ReturnType<typeof useTranslation<typeof en>>["t"];
type Colors = PluginSurfaceProps["theme"]["colors"];

/** Ticks every second while `active`. */
function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const id = setInterval(() => {
      setNow(Date.now());
    }, 1_000);
    return () => {
      clearInterval(id);
    };
  }, [active]);
  return now;
}

function problemText(t: T, code: string): string {
  const k = keyOf(PROBLEMS, code);
  return k === "other" ? t("problem.other", { code }) : t(`problem.${k}`);
}

function errorText(t: T, code: string): string {
  const k = keyOf(ERRORS, code);
  return k === "other" ? t("error.other", { code }) : t(`error.${k}`);
}

function outcomeText(t: T, outcome: string): string {
  const k = keyOf(OUTCOMES, outcome);
  return k === "other" ? t("outcome.other", { outcome }) : t(`outcome.${k}`);
}

function Preparing({
  view,
  t,
  busy,
  onInstall,
  onRetry,
}: {
  view: Extract<ScreenView, { kind: "prepare" }>;
  t: T;
  busy: boolean;
  onInstall: () => void;
  onRetry: () => void;
}) {
  if (view.state === "needs_clt") {
    return (
      <SettingsAction label={t("prepare.needs_clt")} actionLabel={t("prepare.install")} disabled={busy} onPress={onInstall} />
    );
  }
  if (view.state === "failed") {
    const k = keyOf(FAILS, view.reason);
    const reason = k === "other" ? t("fail.other", { detail: view.detail }) : t(`fail.${k}`);
    return (
      <SettingsAction
        label={t("prepare.failed", { reason })}
        hint={t("prepare.buildLog", { path: view.buildLog })}
        actionLabel={t("prepare.retry")}
        disabled={busy}
        onPress={onRetry}
      />
    );
  }
  return <SettingsRow label={t(`prepare.${view.state}`)} />;
}

function NotPaired({
  hub,
  problem,
  t,
  busy,
  onConnect,
}: {
  hub: string;
  problem: string;
  t: T;
  busy: boolean;
  onConnect: (hub: string) => void;
}) {
  const [typed, setTyped] = useState(hub);
  const connect = useCallback(() => {
    onConnect(typed);
  }, [onConnect, typed]);
  return (
    <>
      <SettingsRow label={t("unpaired.lead")} error={problem ? problemText(t, problem) : null} />
      <SettingsInput
        label={t("unpaired.hub")}
        initialValue={hub}
        placeholder="https://hub.example.com"
        onChangeText={setTyped}
        disabled={busy}
      />
      <SettingsAction
        label={t("unpaired.connectHint")}
        actionLabel={t("unpaired.connect")}
        disabled={busy || typed.trim() === ""}
        onPress={connect}
      />
    </>
  );
}

function PairingCard({
  pairing,
  t,
  colors,
  busy,
  onCancel,
}: {
  pairing: Pairing;
  t: T;
  colors: Colors;
  busy: boolean;
  onCancel: () => void;
}) {
  const now = useNow(true);
  const left = secondsLeft(pairing.expires_at, now);
  const phase = pairing.phase === "confirm" ? t("pairing.phase_confirm") : t("pairing.phase_scan");
  const uri = `data:image/png;base64,${pairing.qr_png}`;
  return (
    <>
      <SettingsRow label={t("pairing.scan")} />
      <View style={{ alignItems: "center", paddingVertical: 12, gap: 8 }}>
        {pairing.qr_png ? (
          <Image
            source={{ uri }}
            accessibilityLabel={t("pairing.qr")}
            style={{ width: 208, height: 208, borderRadius: 6 }}
            resizeMode="contain"
          />
        ) : null}
        <Text style={{ color: colors.foregroundMuted }}>{t("pairing.orType")}</Text>
        <Text selectable style={{ color: colors.foreground, fontFamily: "Menlo", fontSize: 20, letterSpacing: 1 }}>
          {groupCode(pairing.code)}
        </Text>
      </View>
      <SettingsAction
        label={left > 0 ? `${phase} · ${clock(left)}` : t("pairing.expired")}
        actionLabel={t("pairing.cancel")}
        disabled={busy}
        onPress={onCancel}
      />
    </>
  );
}

function PairedCard({
  view,
  t,
  busy,
  onUnpair,
}: {
  view: Extract<ScreenView, { kind: "paired" }>;
  t: T;
  busy: boolean;
  onUnpair: () => void;
}) {
  const [more, setMore] = useState(false);
  const toggle = useCallback(() => {
    setMore((m) => !m);
  }, []);
  const who = [view.host, view.name].filter((s) => s !== "").join(" · ");
  const last = view.last
    ? t("paired.lastLogin", {
        alias: view.last.alias,
        time: timeOf(view.last.at),
        outcome: outcomeText(t, view.last.outcome),
      })
    : t("paired.noLogins");
  return (
    <>
      <SettingsAction
        label={who}
        hint={view.repairing ? t("paired.repairing") : last}
        actionLabel={t("paired.more")}
        onPress={toggle}
      />
      {view.problem && view.pairAgain ? (
        <SettingsAction
          label={problemText(t, view.problem)}
          actionLabel={t("paired.pairAgain")}
          disabled={busy}
          onPress={onUnpair}
        />
      ) : view.problem ? (
        <SettingsRow label="" error={problemText(t, view.problem)} />
      ) : null}
      {more ? (
        <>
          <SettingsAction
            label={t("paired.unpair")}
            hint={t("paired.unpairHint")}
            actionLabel={t("paired.unpair")}
            disabled={busy}
            onPress={onUnpair}
          />
          {view.fingerprint ? <SettingsRow label={t("paired.fingerprint")} hint={view.fingerprint} /> : null}
          {view.deviceFingerprint ? (
            <SettingsRow label={t("paired.phoneFingerprint")} hint={view.deviceFingerprint} />
          ) : null}
          <SettingsRow
            label={t("paired.version")}
            hint={t("paired.versionValue", { vaultd: view.version || "?", plugin: view.pluginVersion })}
          />
          <SettingsRow label={t("paired.logFile")} hint={view.log} />
        </>
      ) : null}
    </>
  );
}

/** The dot and word at the section's right edge. */
function Trailing({ view, t, colors }: { view: ScreenView; t: T; colors: Colors }) {
  if (view.kind === "paired") {
    return (
      <Text style={{ color: view.online ? colors.statusSuccess : colors.foregroundMuted }}>
        {view.online ? t("paired.online") : t("paired.offline")}
      </Text>
    );
  }
  return null;
}

/** Polls faster while something is about to change. */
function interval(data: PluginStatus | undefined): number {
  if (!data) return SLOW_MS;
  const kind = viewOf(data).kind;
  return kind === "paired" || kind === "unpaired" ? SLOW_MS : FAST_MS;
}

export function VaultSettings({ theme }: PluginSurfaceProps) {
  const { t } = useTranslation(messages);
  const queryClient = useQueryClient();
  const status = useRpc(statusRpc);
  const pair = useRpc(pairRpc);
  const pairCancel = useRpc(pairCancelRpc);
  const unpair = useRpc(unpairRpc);
  const installClt = useRpc(installCltRpc);
  const rebuild = useRpc(rebuildRpc);
  const [message, setMessage] = useState<string | null>(null);
  const muted = useMemo(() => ({ color: theme.colors.foregroundMuted }), [theme]);
  const alert = useMemo(() => ({ color: theme.colors.statusDanger }), [theme]);

  const query = useQuery({
    queryKey: STATUS_KEY,
    queryFn: () => status({}),
    refetchInterval: (q) => interval(q.state.data),
  });

  const act = useMutation({
    mutationFn: async (run: () => Promise<ControlResult>) => run(),
    onSuccess: (result) => {
      setMessage(result.error ? errorText(t, result.error) : null);
      void queryClient.invalidateQueries({ queryKey: STATUS_KEY });
    },
    onError: () => {
      setMessage(t("noDaemon"));
    },
  });
  const { mutate } = act;
  const busy = act.isPending;

  const onConnect = useCallback(
    (hub: string) => {
      mutate(() => pair({ hub }));
    },
    [mutate, pair],
  );
  const onCancel = useCallback(() => {
    mutate(() => pairCancel({}));
  }, [mutate, pairCancel]);
  const onUnpair = useCallback(() => {
    mutate(() => unpair({}));
  }, [mutate, unpair]);
  const onInstall = useCallback(() => {
    mutate(() => installClt({}));
  }, [mutate, installClt]);
  const onRetry = useCallback(() => {
    mutate(() => rebuild({}));
  }, [mutate, rebuild]);

  if (query.isPending) return <Text style={muted}>{t("loading")}</Text>;
  if (!query.data) return <Text style={alert}>{t("noDaemon")}</Text>;
  const view = viewOf(query.data);

  let body;
  switch (view.kind) {
    case "prepare":
      body = <Preparing view={view} t={t} busy={busy} onInstall={onInstall} onRetry={onRetry} />;
      break;
    case "starting":
      body = <SettingsRow label={view.waiting ? t("waiting") : t("starting")} hint={t("log", { path: view.log })} />;
      break;
    case "error":
      body = <SettingsRow label="" error={errorText(t, view.code)} />;
      break;
    case "unpaired":
      body = <NotPaired key={view.hub} hub={view.hub} problem={view.problem} t={t} busy={busy} onConnect={onConnect} />;
      break;
    case "pairing":
      body = <PairingCard pairing={view.pairing} t={t} colors={theme.colors} busy={busy} onCancel={onCancel} />;
      break;
    case "paired":
      body = <PairedCard view={view} t={t} busy={busy} onUnpair={onUnpair} />;
      break;
  }

  return (
    <SettingsSection title="Vault" trailing={<Trailing view={view} t={t} colors={theme.colors} />}>
      <SettingsCard>{body}</SettingsCard>
      {message ? (
        <Text accessibilityRole="alert" style={alert}>
          {message}
        </Text>
      ) : null}
    </SettingsSection>
  );
}
