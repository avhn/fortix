import { NativeModule, requireNativeModule } from 'expo';
import { useEffect, useState } from 'react';

/** Schema version 1 of the profile document shared with the desktop apps. */
export type Profile = {
  schema_version: 1;
  id: string;
  name: string;
  gateway: { host: string; port: number };
  realm?: string;
  username: string;
  trusted_cert?: string;
  mfa: { mode: 'none' | 'push' | 'prompt' | 'totp' | 'static' };
  routes: { mode: 'gateway' | 'custom' | 'full'; include?: string[]; exclude?: string[]; preserve_lan?: boolean };
  dns: { mode: 'none' | 'split'; domains?: string[] };
};

export type SavedProfile = Profile & { password_saved: boolean };

/** A shared profile may lack any field; it never carries a username or password. */
export type Draft = {
  [K in keyof Omit<Profile, 'gateway'>]?: Partial<Profile[K]>;
} & { gateway?: Partial<Profile['gateway']> };

export type State =
  | 'disconnected'
  | 'connecting'
  | 'signing_in'
  | 'connected'
  | 'reconnecting'
  | 'waiting_network'
  | 'disconnecting'
  | 'failed';

export type Status = {
  state: State;
  profile?: string;
  code?: 'password' | 'sign_in' | 'trust' | 'gateway' | 'network' | 'system';
  detail?: string;
  address?: string;
  retry_ms?: number;
  challenge?: { seq: number; kind: 'password' | 'code'; prompt: string };
  certificate?: { gateway: string; digest: string; subject: string; issuer: string };
  /** The device forces its own encrypted DNS server, which bypasses the VPN's. */
  private_dns?: boolean;
  /** The VPN's DNS resolver is in use; only reported while connected. */
  vpn_dns?: boolean;
  /** The system keeps the VPN on, so only its settings can end it. */
  always_on?: boolean;
};

declare class TunnelModule extends NativeModule<{ onStatus: (event: { status: string }) => void }> {
  status(): string;
  profiles(): Promise<string>;
  save(document: string, password: string | null): Promise<string>;
  remove(id: string): Promise<void>;
  forgetPassword(id: string): Promise<void>;
  disclosureAccepted(): Promise<boolean>;
  acceptDisclosure(): Promise<void>;
  parseShared(text: string): Promise<string>;
  connect(id: string): Promise<boolean>;
  disconnect(): Promise<void>;
  answer(seq: number, secret: string, remember: boolean): Promise<void>;
  openVpnSettings(): Promise<void>;
  connectionLog(): Promise<string>;
  notices(): Promise<string>;
}

const native = requireNativeModule<TunnelModule>('FortixTunnel');

export const {
  connect, disconnect, answer, remove, forgetPassword, disclosureAccepted, acceptDisclosure, openVpnSettings, connectionLog, notices,
} = {
  connect: (id: string) => native.connect(id),
  disconnect: () => native.disconnect(),
  answer: (seq: number, secret: string, remember: boolean) => native.answer(seq, secret, remember),
  remove: (id: string) => native.remove(id),
  /** Deletes the saved password and keeps the profile. */
  forgetPassword: (id: string) => native.forgetPassword(id),
  /** Whether the user agreed to what the app says about the VPN before its first use. */
  disclosureAccepted: () => native.disclosureAccepted(),
  acceptDisclosure: () => native.acceptDisclosure(),
  openVpnSettings: () => native.openVpnSettings(),
  /** Times, states, networks and error messages of recent connections. */
  connectionLog: () => native.connectionLog(),
  /** License texts of the software inside the app. */
  notices: () => native.notices(),
};

/** Returns an error's own message without the call names that Expo puts before it. */
export function explain(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.split('Caused by: ').pop() ?? message;
}

/** Lists saved profiles sorted by name. */
export async function listProfiles(): Promise<SavedProfile[]> {
  return JSON.parse(await native.profiles());
}

/** Validates and stores a profile; a null password keeps the saved one. */
export async function saveProfile(profile: Profile, password: string | null): Promise<void> {
  await native.save(JSON.stringify(profile), password);
}

/** Reads the profiles of a file exported by a desktop app. */
export async function parseShared(text: string): Promise<Draft[]> {
  return JSON.parse(await native.parseShared(text));
}

/** Follows the tunnel, which keeps running while no screen is open. */
export function useStatus(): Status {
  const [status, setStatus] = useState<string>(() => native.status());
  useEffect(() => {
    const subscription = native.addListener('onStatus', (event) => setStatus(event.status));
    // A change between the first render and this subscription would be missed.
    setStatus(native.status());
    return () => subscription.remove();
  }, []);
  return JSON.parse(status);
}
