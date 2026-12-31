import { useState } from 'react';
import { Alert, KeyboardAvoidingView, Modal, Platform, ScrollView, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';

import { Draft, explain, forgetPassword, Profile, remove, SavedProfile, saveProfile } from '../modules/fortix-tunnel';
import { Button, Card, Choice, Field, report, styles, Text, Toggle, useTheme } from './ui';

/** Splits a user-typed list at commas, spaces and line breaks. */
const list = (text: string) => text.split(/[\s,;]+/).filter(Boolean);

/** Makes an unused identifier from the profile name. */
function newID(name: string, taken: string[]): string {
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 50) || 'vpn';
  let id = base;
  for (let n = 2; taken.includes(id); n++) id = `${base}-${n}`;
  return id;
}

/** Reads "gateway.host: must be ..." lines into one message per field. */
function fieldErrors(message: string): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const line of message.split('\n')) {
    // Other messages may contain a colon too, so only known fields count.
    const match = /(?:^|\s)((?:gateway|mfa|routes|dns)\.[a-z_]+|id|name|realm|username|trusted_cert)(?:\[\d+\])?: (.+)$/.exec(line);
    if (match) errors[match[1]] ??= match[2];
  }
  return errors;
}

/** Creates or edits a profile. Fields it does not show are kept. */
export function Editor(props: { source: Draft | SavedProfile; saved?: SavedProfile; taken: string[]; onClose: () => void }) {
  const theme = useTheme();
  const { source, saved } = props;
  const [name, setName] = useState(source.name?.toString() ?? '');
  const [host, setHost] = useState(source.gateway?.host ?? '');
  const [port, setPort] = useState(String(source.gateway?.port ?? 443));
  const [realm, setRealm] = useState(source.realm?.toString() ?? '');
  const [username, setUsername] = useState(source.username?.toString() ?? '');
  const [password, setPassword] = useState('');
  const [passwordSaved, setPasswordSaved] = useState(saved?.password_saved ?? false);
  const [domains, setDomains] = useState((source.dns?.domains ?? []).join(', '));
  const [mode, setMode] = useState<Profile['routes']['mode']>(source.routes?.mode ?? 'gateway');
  const [include, setInclude] = useState((source.routes?.include ?? []).join(', '));
  const [exclude, setExclude] = useState((source.routes?.exclude ?? []).join(', '));
  const [push, setPush] = useState(source.mfa?.mode === 'push');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [failure, setFailure] = useState('');

  async function save() {
    const names = list(domains.toLowerCase()).map((domain) => domain.replace(/^\*\./, ''));
    const { password_saved: _, ...kept } = { password_saved: false, ...source };
    const sameGateway = host.trim().toLowerCase() === source.gateway?.host && Number(port) === source.gateway?.port;
    const profile = {
      ...kept,
      schema_version: 1,
      id: saved?.id ?? newID(name, props.taken),
      name: name.trim(),
      gateway: { host: host.trim().toLowerCase(), port: Number(port) },
      realm: realm.trim() || undefined,
      username: username.trim(),
      // A certificate confirmed for one gateway says nothing about another.
      trusted_cert: sameGateway ? saved?.trusted_cert : undefined,
      mfa: push ? { mode: 'push' } : source.mfa && source.mfa.mode !== 'push' ? source.mfa : { mode: 'none' },
      routes: {
        ...source.routes,
        mode,
        include: mode === 'custom' ? list(include) : undefined,
        exclude: mode === 'custom' || !list(exclude).length ? undefined : list(exclude),
      },
      dns: names.length ? { mode: 'split', domains: names } : { mode: 'none' },
    } as Profile;
    try {
      await saveProfile(profile, password || null);
      props.onClose();
    } catch (error) {
      const message = explain(error);
      const found = fieldErrors(message);
      for (const [field, value] of Object.entries({ name, 'gateway.host': host, username })) {
        if (!value.trim()) found[field] = 'Required';
      }
      setErrors(found);
      setFailure(Object.keys(found).length ? 'Some fields need a correction.' : message);
    }
  }

  function confirmRemove(profile: SavedProfile) {
    Alert.alert(`Delete ${profile.name}?`, 'The profile and its saved password are removed from this device.', [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Delete', style: 'destructive', onPress: () => remove(profile.id).then(props.onClose).catch(report('Could not delete')) },
    ]);
  }

  function confirmForget(profile: SavedProfile) {
    Alert.alert('Forget the saved password?', 'The profile stays. You are asked for the password when you connect.', [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Forget',
        style: 'destructive',
        onPress: () => forgetPassword(profile.id).then(() => setPasswordSaved(false)).catch(report('Could not forget the password')),
      },
    ]);
  }

  return (
    <Modal animationType="slide" onRequestClose={props.onClose}>
      <SafeAreaProvider>
        <SafeAreaView style={[styles.grow, { backgroundColor: theme.background }]}>
          {/* iOS scroll views make room for the keyboard and reveal the focused field themselves. */}
          <KeyboardAvoidingView behavior="padding" enabled={Platform.OS !== 'ios'} style={styles.grow}>
            <ScrollView automaticallyAdjustKeyboardInsets contentContainerStyle={styles.screen} keyboardShouldPersistTaps="handled">
              <Text accessibilityRole="header" style={[styles.title, { color: theme.text }]}>{saved ? 'Edit profile' : 'New profile'}</Text>
              <Card>
                <Field label="Name" value={name} onChangeText={setName} placeholder="Work" autoCapitalize="words" error={errors.name} />
                <Field label="Gateway" value={host} onChangeText={setHost} placeholder="vpn.example.com" keyboardType="url" error={errors['gateway.host']} />
                <Field label="Port" value={port} onChangeText={setPort} keyboardType="number-pad" error={errors['gateway.port']} />
                <Field label="Realm (optional)" value={realm} onChangeText={setRealm} error={errors.realm} />
              </Card>
              <Card>
                <Field label="Username" value={username} onChangeText={setUsername} autoComplete="username" error={errors.username} />
                <Field
                  label="Password"
                  value={password}
                  onChangeText={setPassword}
                  secureTextEntry
                  autoComplete="current-password"
                  placeholder={passwordSaved ? 'Saved' : ''}
                  hint="Optional. Saved encrypted on this device. Without it, you are asked each time you connect."
                />
                {saved && passwordSaved ? <Button title="Forget password" onPress={() => confirmForget(saved)} /> : null}
                <Toggle label="Approve sign-in on my phone" hint="Turn on when the gateway sends a push request." value={push} onChange={setPush} />
              </Card>
              <Card>
                <Field
                  label="Internal domains"
                  value={domains}
                  onChangeText={setDomains}
                  placeholder="corp.example.com"
                  keyboardType="url"
                  error={errors['dns.domains'] ?? errors['dns.mode']}
                  hint="Names to look up with the VPN's DNS servers. With All traffic, every name uses them."
                />
                <Choice
                  label="Traffic through the VPN"
                  value={mode}
                  onChange={setMode}
                  options={[['gateway', 'Gateway list'], ['custom', 'My list'], ['full', 'All traffic']]}
                />
                {mode === 'full' ? (
                  <Text style={{ color: theme.muted }}>
                    All traffic and name lookups, unless the gateway limits the VPN to its own list.
                    {Platform.OS === 'android' ? ' Printers and other devices on your local network are not reachable, unless you keep that network outside the VPN below.' : ''}
                  </Text>
                ) : null}
                {mode === 'custom' ? (
                  <Field label="Networks" value={include} onChangeText={setInclude} placeholder="10.20.0.0/16" error={errors['routes.include']} />
                ) : (
                  <Field
                    label="Networks kept outside the VPN (optional)"
                    value={exclude}
                    onChangeText={setExclude}
                    error={errors['routes.exclude']}
                    hint={`Traffic to these networks does not use the VPN.${Platform.OS === 'android' ? ' Add your local network to reach its printers and other devices.' : ''}`}
                  />
                )}
              </Card>
              {failure ? <Text accessibilityLiveRegion="polite" style={[styles.body, { color: theme.bad }]}>{failure}</Text> : null}
              <View style={styles.row}>
                <View style={styles.grow}><Button title="Cancel" onPress={props.onClose} /></View>
                <View style={styles.grow}><Button title="Save" kind="primary" onPress={save} /></View>
              </View>
              {saved ? <Button title="Delete profile" kind="danger" onPress={() => confirmRemove(saved)} /> : null}
            </ScrollView>
          </KeyboardAvoidingView>
        </SafeAreaView>
      </SafeAreaProvider>
    </Modal>
  );
}
