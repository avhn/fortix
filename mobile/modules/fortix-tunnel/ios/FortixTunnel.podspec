Pod::Spec.new do |s|
  s.name = 'FortixTunnel'
  s.version = '0.1.0'
  s.summary = 'Fortix Expo VPN bridge'
  s.homepage = 'https://github.com/avhn/fortix'
  s.license = { :type => 'GPL-3.0-or-later' }
  s.author = 'Rosary, LLC'
  s.source = { :path => '.' }
  s.platform = :ios, '16.4'
  s.swift_version = '5.0'
  s.source_files = 'src/**/*.swift'
  s.vendored_frameworks = 'Core.xcframework'
  s.frameworks = 'NetworkExtension', 'Security'
  s.dependency 'ExpoModulesCore'
end
