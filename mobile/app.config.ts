import type { ConfigContext, ExpoConfig } from 'expo/config';

/**
 * Signs the iOS app for one Apple developer team. Apple gives a bundle identifier to one
 * team only, so another team also needs its own. The app and its tunnel share profiles
 * through the app group and passwords through the keychain group.
 */
function ios(config: Partial<ExpoConfig>): ExpoConfig['ios'] {
  const bundleIdentifier = process.env.FORTIX_IOS_BUNDLE_ID || 'com.github.avhn.fortix';
  return {
    ...config.ios,
    bundleIdentifier,
    appleTeamId: process.env.FORTIX_IOS_TEAM || '4B44PARZWB',
    entitlements: {
      'com.apple.security.application-groups': [`group.${bundleIdentifier}`],
      'com.apple.developer.networking.networkextension': ['packet-tunnel-provider'],
      'keychain-access-groups': [`$(AppIdentifierPrefix)${bundleIdentifier}`],
    },
  };
}

export default ({ config: base }: ConfigContext) => {
  const config = { ...base, ios: ios(base) };
  const version = process.env.FORTIX_VERSION;
  if (version === undefined) return config;

  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([\da-z-]+(?:\.[\da-z-]+)*))?(?:\+[\da-z-]+(?:\.[\da-z-]+)*)?$/i.exec(version);
  if (!match || match[0] !== version) throw new Error('FORTIX_VERSION must be a version such as 1.2.3 or 1.2.3-rc.1');

  const [, major, minor, patch, prerelease] = match;
  if (Number(minor) > 99 || Number(patch) > 99) {
    throw new Error('FORTIX_VERSION minor and patch must be between 0 and 99');
  }

  const prereleaseNumber = prerelease?.split('.').reverse().find((part) => /^\d+$/.test(part));
  const sequence = prerelease === undefined ? 99 : Number(prereleaseNumber ?? 0);
  if (prerelease !== undefined && sequence > 98) {
    throw new Error('FORTIX_VERSION prerelease number must be between 0 and 98');
  }

  const build = (Number(major) * 10000 + Number(minor) * 100 + Number(patch)) * 100 + sequence;
  if (build < 1 || build > 2100000000) {
    throw new Error('FORTIX_VERSION build number must be between 1 and 2100000000 for Android');
  }

  return {
    ...config,
    version,
    android: { ...config.android, versionCode: build },
    ios: { ...config.ios, version: `${major}.${minor}.${patch}`, buildNumber: String(build) },
  };
};
