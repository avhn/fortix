import { Modal, Platform, ScrollView, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';

import { Button, Card, styles, Text, useTheme } from './ui';

const facts: [string, string][] = [
  [
    'Your traffic',
    `Fortix uses ${Platform.OS === 'ios' ? 'iOS' : 'Android'}'s VPN service to send this device's traffic to the VPN gateway you entered. Your profile decides which traffic: some networks, or all of it.`,
  ],
  ['Your sign-in', 'Your username and password go only to that gateway.'],
  ['Nobody else', 'Rosary, LLC, the maker of Fortix, and others receive nothing from this app. It has no analytics, and we run no servers for it.'],
  ['On this device', 'A saved password is encrypted and stays on this device. To not save it, leave it out of the profile and turn off Save password when you sign in.'],
];

/** Explains what the VPN does with the user's data, before the first connection. */
export function Disclosure(props: { onAgree: () => void; onCancel: () => void }) {
  const theme = useTheme();
  return (
    <Modal animationType="slide" onRequestClose={props.onCancel}>
      <SafeAreaProvider>
        <SafeAreaView style={[styles.grow, { backgroundColor: theme.background }]}>
          <ScrollView contentContainerStyle={styles.screen}>
            <Text accessibilityRole="header" style={[styles.title, { color: theme.text }]}>Before you connect</Text>
            <Card>
              {facts.map(([title, text]) => (
                <View key={title}>
                  <Text style={[styles.heading, { color: theme.text }]}>{title}</Text>
                  <Text style={[styles.body, { color: theme.text }]}>{text}</Text>
                </View>
              ))}
            </Card>
            <Button title="Agree and connect" kind="primary" onPress={props.onAgree} />
            <Button title="Cancel" onPress={props.onCancel} />
          </ScrollView>
        </SafeAreaView>
      </SafeAreaProvider>
    </Modal>
  );
}
