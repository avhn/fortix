const { AndroidConfig, withAndroidStyles } = require('expo/config-plugins');

/**
 * Gives native text, such as Android's dialogs, the family that expo-font embeds. Some
 * phones replace the system font, so the app must never fall back to it.
 */
module.exports = (config) =>
  withAndroidStyles(config, (styles) => {
    // Android reads the first name, the AppCompat widgets the second.
    for (const name of ['android:fontFamily', 'fontFamily']) {
      styles.modResults = AndroidConfig.Styles.assignStylesValue(styles.modResults, {
        add: true,
        parent: AndroidConfig.Styles.getAppThemeGroup(),
        name,
        value: '@font/xml_inter',
      });
    }
    return styles;
  });
