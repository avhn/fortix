import * as DocumentPicker from 'expo-document-picker';
import { File } from 'expo-file-system';
import { StatusBar } from 'expo-status-bar';
import { useCallback, useEffect, useState } from 'react';
import { Alert, Platform, ScrollView, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';

import {
  acceptDisclosure,
  connect,
  connectionLog,
  disclosureAccepted,
  disconnect,
  Draft,
  listProfiles,
  notices,
  openVpnSettings,
  parseShared,
  SavedProfile,
  saveProfile,
  State,
  Status,
  useStatus,
} from './modules/fortix-tunnel';
import { Challenge } from './src/Challenge';
import { Disclosure } from './src/Disclosure';
import { Editor } from './src/Editor';
import { Reader } from './src/Reader';
import { Button, Card, report, styles, Text, useTheme } from './src/ui';

const labels: Record<State, string> = {
  disconnected: 'Not connected',
  connecting: 'Connecting',
  signing_in: 'Signing in',
  connected: 'Connected',
  reconnecting: 'Reconnecting',
  waiting_network: 'Waiting for a network',
  disconnecting: 'Disconnecting',
  failed: 'Not connected',
};

const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

/** Shows a digest in groups that a person can compare with the administrator's. */
const fingerprint = (digest: string) => digest.toUpperCase().match(/.{1,4}/g)?.join(' ') ?? digest;

/** Asks before trusting an unknown gateway certificate, then connects again. */
function confirmTrust(profile: SavedProfile, certificate: NonNullable<Status['certificate']>, onConnect: () => Promise<void>) {
  const { password_saved: _, ...document } = profile;
  Alert.alert(
    'Trust this gateway?',
    `${profile.gateway.host} presented a certificate this device does not trust. Compare the SHA-256 fingerprint with your administrator before you continue.\n\n${fingerprint(certificate.digest)}\n\nIssued to: ${certificate.subject}\nIssued by: ${certificate.issuer}`,
    [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Trust and connect',
        onPress: () =>
          saveProfile({ ...document, trusted_cert: certificate.digest }, null)
            .then(onConnect)
            .catch(report('Could not connect')),
      },
    ],
  );
}

function ProfileCard(props: { profile: SavedProfile; status: Status; onEdit: () => void; onConnect: () => Promise<void> }) {
  const theme = useTheme();
  const { profile } = props;
  const status: Status = props.status.profile === profile.id ? props.status : { state: 'disconnected' };
  const idle = status.state === 'disconnected' || status.state === 'failed';
  const colour = { connected: theme.good, disconnected: theme.muted, failed: theme.bad }[status.state as string] ?? theme.busy;
  const dnsBypassed = status.private_dns && status.vpn_dns;
  // An edited profile may point elsewhere since the certificate was presented.
  const { host, port } = profile.gateway;
  const endpoint = host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
  const certificate = status.certificate?.gateway === endpoint ? status.certificate : undefined;
  return (
    <Card>
      <View style={styles.row}>
        <View style={styles.grow}>
          <Text style={[styles.heading, { color: theme.text }]}>{profile.name}</Text>
          <Text style={{ color: theme.muted }}>{profile.username} at {profile.gateway.host}</Text>
        </View>
        <Button title="Edit" onPress={props.onEdit} disabled={!idle} />
      </View>
      <View accessibilityLiveRegion="polite">
        <Text style={[styles.body, { color: colour, fontWeight: '600' }]}>{labels[status.state]}</Text>
        {status.address ? <Text style={{ color: theme.muted }}>VPN address {status.address}</Text> : null}
        {status.detail ? <Text style={{ color: theme.muted }}>{sentence(status.detail)}</Text> : null}
      </View>
      {dnsBypassed ? (
        <Text style={{ color: theme.busy }}>
          Private DNS is set to a fixed provider on this device, so names are not looked up through the VPN and
          internal names may not work. Set it to Automatic in the network settings.
        </Text>
      ) : null}
      {certificate ? <Button title="Review certificate" onPress={() => confirmTrust(profile, certificate, props.onConnect)} /> : null}
      {idle ? (
        <Button title="Connect" kind="primary" onPress={() => props.onConnect().catch(report('Could not connect'))} />
      ) : status.always_on ? (
        <>
          <Text style={{ color: theme.muted }}>Always-on VPN is turned on for Fortix. To disconnect, turn it off in the VPN settings.</Text>
          <Button title="Open VPN settings" onPress={() => openVpnSettings().catch(report('Could not open settings'))} />
        </>
      ) : (
        <Button title="Disconnect" disabled={status.state === 'disconnecting'} onPress={() => disconnect().catch(report('Could not disconnect'))} />
      )}
    </Card>
  );
}

type Editing = { source: Draft | SavedProfile; saved?: SavedProfile };

function Home() {
  const theme = useTheme();
  const status = useStatus();
  const [profiles, setProfiles] = useState<SavedProfile[]>([]);
  const [queue, setQueue] = useState<Editing[]>([]);
  const [reading, setReading] = useState<{ title: string; text: string; hint?: string }>();
  // The profile that waits for the user to agree to the VPN explanation.
  const [asking, setAsking] = useState<string>();

  const reload = useCallback(() => {
    listProfiles().then(setProfiles, report('Could not read profiles'));
  }, []);
  // A trusted certificate or a dropped password also changes the stored profiles.
  useEffect(reload, [reload, status.state]);

  /** Connects, but explains the VPN first when the user has not agreed to it yet. */
  async function start(id: string) {
    if (await disclosureAccepted()) await connect(id);
    else setAsking(id);
  }

  async function agree(id: string) {
    setAsking(undefined);
    await acceptDisclosure();
    await connect(id);
  }

  async function importFile() {
    const picked = await DocumentPicker.getDocumentAsync({ copyToCacheDirectory: true });
    if (picked.canceled) return;
    const file = new File(picked.assets[0].uri);
    try {
      setQueue((await parseShared(await file.text())).map((source) => ({ source })));
    } finally {
      file.delete();
    }
  }

  const showLog = async () =>
    setReading({
      title: 'Connection log',
      hint: 'Times, networks and error messages. No passwords, traffic or visited sites.',
      text: await connectionLog(),
    });
  const showLicenses = async () => setReading({ title: 'Licenses', text: await notices() });

  const editing = queue[0];
  const name = profiles.find((profile) => profile.id === status.profile)?.name ?? 'the VPN';
  return (
    <SafeAreaView style={[styles.grow, { backgroundColor: theme.background }]}>
      <ScrollView contentContainerStyle={styles.screen}>
        <Text accessibilityRole="header" style={[styles.title, { color: theme.text }]}>Fortix</Text>
        {profiles.length === 0 ? (
          <Text style={[styles.body, { color: theme.muted }]}>
            Add your gateway, or import the profile file exported from Fortix on your computer.
          </Text>
        ) : null}
        {profiles.map((profile) => (
          <ProfileCard
            key={profile.id}
            profile={profile}
            status={status}
            onEdit={() => setQueue([{ source: profile, saved: profile }])}
            onConnect={() => start(profile.id)}
          />
        ))}
        <Button title="Add profile" kind={profiles.length ? 'plain' : 'primary'} onPress={() => setQueue([{ source: {} }])} />
        <Button title="Import profile file" onPress={() => importFile().catch(report('Could not import'))} />
        {Platform.OS === 'android' && profiles.length ? (
          <>
            <Button title="Always-on VPN settings" onPress={() => openVpnSettings().catch(report('Could not open settings'))} />
            <Text style={{ color: theme.muted }}>
              Always-on connects the profile you used last after a restart. It needs a saved password, and sign-in codes or approvals still need you.
              Blocking connections without VPN also stops all traffic the VPN does not carry, so use it only with the
              "All traffic" option.
            </Text>
          </>
        ) : null}
        <View style={styles.row}>
          <View style={styles.grow}><Button title="Connection log" onPress={() => showLog().catch(report('Could not read the log'))} /></View>
          {Platform.OS === 'android' ? (
            <View style={styles.grow}><Button title="Licenses" onPress={() => showLicenses().catch(report('Could not read the licenses'))} /></View>
          ) : null}
        </View>
      </ScrollView>
      {reading ? <Reader {...reading} onClose={() => setReading(undefined)} /> : null}
      {editing ? (
        <Editor
          key={`${queue.length}`}
          source={editing.source}
          saved={editing.saved}
          taken={profiles.map((profile) => profile.id)}
          onClose={() => {
            setQueue((rest) => rest.slice(1));
            reload();
          }}
        />
      ) : null}
      {asking ? (
        <Disclosure onAgree={() => agree(asking).catch(report('Could not connect'))} onCancel={() => setAsking(undefined)} />
      ) : null}
      {status.challenge ? <Challenge key={status.challenge.seq} request={status.challenge} name={name} /> : null}
    </SafeAreaView>
  );
}

export default function App() {
  return (
    <SafeAreaProvider>
      <StatusBar style="auto" />
      <Home />
    </SafeAreaProvider>
  );
}
