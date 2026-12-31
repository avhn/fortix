Pod::Spec.new do |s|
  s.name = 'FortixPacketSupport'
  s.version = '0.1.0'
  s.summary = 'Fortix packet tunnel core and shared store'
  s.homepage = 'https://github.com/avhn/fortix'
  s.license = { :type => 'GPL-3.0-or-later' }
  s.author = 'Rosary, LLC'
  s.source = { :path => '.' }
  s.platform = :ios, '16.4'
  s.swift_version = '5.0'
  s.source_files = 'src/Shared/**/*.swift'
  s.vendored_frameworks = 'Core.xcframework'
  s.frameworks = 'Security'
  s.pod_target_xcconfig = { 'APPLICATION_EXTENSION_API_ONLY' => 'YES' }
end
