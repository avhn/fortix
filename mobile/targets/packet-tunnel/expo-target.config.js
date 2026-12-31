/** @type {import('@bacons/apple-targets/app.plugin').ConfigFunction} */
module.exports = (config) => ({
  type: 'network-packet-tunnel',
  name: 'packet-tunnel',
  displayName: 'Fortix Packet Tunnel',
  bundleIdentifier: '.packet-tunnel',
  deploymentTarget: config.plugins.find((plugin) =>
    Array.isArray(plugin) && plugin[0] === 'expo-build-properties'
  )[1].ios.deploymentTarget,
  frameworks: ['NetworkExtension', 'Network'],
  entitlements: config.ios.entitlements,
});
