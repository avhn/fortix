import { FlatList, Modal, Share, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';

import { Button, report, styles, Text, useTheme } from './ui';

/** Shows a long text, such as the connection log. A hint also offers to share it. */
export function Reader(props: { title: string; text: string; hint?: string; onClose: () => void }) {
  const theme = useTheme();
  return (
    <Modal animationType="slide" onRequestClose={props.onClose}>
      <SafeAreaProvider>
        <SafeAreaView style={[styles.grow, { backgroundColor: theme.background }]}>
          <View style={styles.screen}>
            <Text accessibilityRole="header" style={[styles.title, { color: theme.text }]}>{props.title}</Text>
            {props.hint ? <Text style={{ color: theme.muted }}>{props.hint}</Text> : null}
          </View>
          {/* A list keeps hundreds of kilobytes of license text quick to open. */}
          <FlatList
            style={styles.grow}
            contentContainerStyle={styles.lines}
            data={props.text.split('\n')}
            keyExtractor={(_, index) => String(index)}
            renderItem={({ item }) => <Text selectable style={[styles.small, { color: theme.text }]}>{item}</Text>}
          />
          <View style={[styles.screen, styles.row]}>
            <View style={styles.grow}><Button title="Close" onPress={props.onClose} /></View>
            {props.hint ? (
              <View style={styles.grow}>
                <Button title="Share" kind="primary" onPress={() => Share.share({ message: props.text }).catch(report('Could not share'))} />
              </View>
            ) : null}
          </View>
        </SafeAreaView>
      </SafeAreaProvider>
    </Modal>
  );
}
