import { useState } from 'react';
import { KeyboardAvoidingView, Modal, View } from 'react-native';

import { answer, disconnect, Status } from '../modules/fortix-tunnel';
import { Button, Card, Field, report, styles, Text, Toggle, useTheme } from './ui';

/** Asks for the password or sign-in code the gateway wants. Use the seq as its key. */
export function Challenge(props: { request: NonNullable<Status['challenge']>; name: string }) {
  const theme = useTheme();
  const [secret, setSecret] = useState('');
  const [remember, setRemember] = useState(true);
  const password = props.request.kind === 'password';
  const send = () => {
    if (secret) answer(props.request.seq, secret, password && remember).catch(report('Could not sign in'));
  };
  const cancel = () => {
    disconnect().catch(report('Could not disconnect'));
  };
  return (
    <Modal transparent animationType="fade" onRequestClose={cancel}>
      <KeyboardAvoidingView behavior="padding" style={styles.backdrop}>
        <Card>
          <Text accessibilityRole="header" style={[styles.heading, { color: theme.text }]}>Sign in to {props.name}</Text>
          <Field
            label={password ? 'Password' : props.request.prompt || 'Code'}
            value={secret}
            onChangeText={setSecret}
            autoFocus
            secureTextEntry={password}
            autoComplete={password ? 'current-password' : 'one-time-code'}
            onSubmitEditing={send}
          />
          {password ? <Toggle label="Save password" value={remember} onChange={setRemember} /> : null}
          <View style={styles.row}>
            <View style={styles.grow}><Button title="Cancel" onPress={cancel} /></View>
            <View style={styles.grow}><Button title="Sign in" kind="primary" disabled={!secret} onPress={send} /></View>
          </View>
        </Card>
      </KeyboardAvoidingView>
    </Modal>
  );
}
