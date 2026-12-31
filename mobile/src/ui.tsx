import { ReactNode } from 'react';
import {
  Alert,
  Pressable,
  StyleSheet,
  Switch,
  Text as PlainText,
  TextInput,
  TextInputProps,
  TextProps,
  useColorScheme,
  View,
} from 'react-native';

import { explain } from '../modules/fortix-tunnel';

const light = {
  background: '#f2f4f7', card: '#ffffff', text: '#12161f', muted: '#5b6475', line: '#dde1e8',
  accent: '#0b6e63', onAccent: '#ffffff', good: '#0b7a5b', busy: '#8a5a00', bad: '#b3261e',
};

const dark: typeof light = {
  background: '#101219', card: '#1b1e28', text: '#eef1f6', muted: '#9aa3b5', line: '#2d3140',
  accent: '#7ff0d2', onAccent: '#08201b', good: '#7ff0d2', busy: '#ffc66b', bad: '#ff8a80',
};

/** Returns a handler that shows an error below title. */
export const report = (title: string) => (error: unknown) => Alert.alert(title, explain(error));

/** Colours for the current light or dark appearance. */
export function useTheme() {
  return useColorScheme() === 'dark' ? dark : light;
}

/** Text in Inter. Use it instead of React Native's, whose default font some phones replace. */
export function Text(props: TextProps) {
  return <PlainText {...props} style={[styles.font, props.style]} />;
}

export function Button(props: { title: string; onPress: () => void; kind?: 'primary' | 'plain' | 'danger'; disabled?: boolean }) {
  const theme = useTheme();
  const primary = props.kind === 'primary';
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityState={{ disabled: props.disabled }}
      disabled={props.disabled}
      onPress={props.onPress}
      style={({ pressed }) => [
        styles.button,
        { backgroundColor: primary ? theme.accent : 'transparent', borderColor: primary ? theme.accent : theme.line },
        (pressed || props.disabled) && styles.dim,
      ]}
    >
      <Text style={[styles.buttonText, { color: primary ? theme.onAccent : props.kind === 'danger' ? theme.bad : theme.text }]}>
        {props.title}
      </Text>
    </Pressable>
  );
}

export function Card(props: { children: ReactNode }) {
  const theme = useTheme();
  return <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.line }]}>{props.children}</View>;
}

export function Field(props: TextInputProps & { label: string; error?: string; hint?: string }) {
  const theme = useTheme();
  const { label, error, hint, ...input } = props;
  return (
    <View style={styles.field}>
      <Text style={[styles.label, { color: theme.muted }]}>{label}</Text>
      <TextInput
        accessibilityLabel={label}
        autoCapitalize="none"
        autoCorrect={false}
        placeholderTextColor={theme.muted}
        {...input}
        style={[styles.font, styles.input, { color: theme.text, borderColor: error ? theme.bad : theme.line, backgroundColor: theme.background }]}
      />
      {error ? <Text style={{ color: theme.bad }}>{error}</Text> : hint ? <Text style={{ color: theme.muted }}>{hint}</Text> : null}
    </View>
  );
}

export function Toggle(props: { label: string; hint?: string; value: boolean; onChange: (value: boolean) => void }) {
  const theme = useTheme();
  return (
    <View style={styles.toggle}>
      <View style={styles.grow}>
        <Text style={[styles.body, { color: theme.text }]}>{props.label}</Text>
        {props.hint ? <Text style={{ color: theme.muted }}>{props.hint}</Text> : null}
      </View>
      <Switch
        accessibilityLabel={props.label}
        value={props.value}
        onValueChange={props.onChange}
        trackColor={{ true: theme.accent, false: theme.line }}
        thumbColor="#ffffff"
      />
    </View>
  );
}

/** A row of mutually exclusive choices. */
export function Choice<T extends string>(props: { label: string; options: [T, string][]; value: T; onChange: (value: T) => void }) {
  const theme = useTheme();
  return (
    <View style={styles.field} accessibilityRole="radiogroup" accessibilityLabel={props.label}>
      <Text style={[styles.label, { color: theme.muted }]}>{props.label}</Text>
      <View style={[styles.choices, { borderColor: theme.line }]}>
        {props.options.map(([value, title]) => {
          const selected = value === props.value;
          return (
            <Pressable
              key={value}
              accessibilityRole="radio"
              accessibilityState={{ checked: selected }}
              onPress={() => props.onChange(value)}
              style={[styles.choice, selected && { backgroundColor: theme.accent }]}
            >
              <Text style={{ color: selected ? theme.onAccent : theme.text, fontWeight: '600' }}>{title}</Text>
            </Pressable>
          );
        })}
      </View>
    </View>
  );
}

export const styles = StyleSheet.create({
  font: { fontFamily: 'Inter' },
  grow: { flex: 1 },
  screen: { padding: 16, gap: 16, width: '100%', maxWidth: 640, alignSelf: 'center' },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12 },
  title: { fontSize: 28, fontWeight: '700' },
  heading: { fontSize: 18, fontWeight: '600' },
  body: { fontSize: 16, lineHeight: 22 },
  lines: { paddingHorizontal: 16, width: '100%', maxWidth: 640, alignSelf: 'center' },
  small: { fontSize: 13, lineHeight: 19 },
  card: { borderRadius: 16, borderWidth: StyleSheet.hairlineWidth, padding: 16, gap: 12 },
  button: { minHeight: 48, borderRadius: 12, borderWidth: 1, paddingHorizontal: 18, alignItems: 'center', justifyContent: 'center' },
  buttonText: { fontSize: 16, fontWeight: '600' },
  dim: { opacity: 0.5 },
  field: { gap: 6 },
  label: { fontSize: 14, fontWeight: '600' },
  input: { minHeight: 48, borderRadius: 12, borderWidth: 1, paddingHorizontal: 14, fontSize: 16 },
  toggle: { flexDirection: 'row', alignItems: 'center', gap: 12, minHeight: 48 },
  choices: { flexDirection: 'row', borderWidth: 1, borderRadius: 12, overflow: 'hidden' },
  choice: { flex: 1, minHeight: 46, alignItems: 'center', justifyContent: 'center' },
  backdrop: { flex: 1, justifyContent: 'center', padding: 24, backgroundColor: '#0009' },
});
