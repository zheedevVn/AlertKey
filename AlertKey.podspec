Pod::Spec.new do |s|
  s.name             = 'AlertKey'
  s.version          = '1.0.0'
  s.summary          = 'iOS Objective-C Glossy Glass Alert & Anti-Cheat Key/UDID/IP Overlay Framework.'
  s.homepage         = 'https://github.com/zheedevVn/AlertKey'
  s.license          = { :type => 'MIT' }
  s.author           = { 'zheedevVn' => 'zheedevVn@users.noreply.github.com' }
  s.source           = { :git => 'https://github.com/zheedevVn/AlertKey.git', :tag => s.version.to_s }
  s.ios.deployment_target = '14.0'
  s.source_files     = 'Sources/AlertKey/**/*.{h,m}'
  s.public_header_files = 'Sources/AlertKey/include/*.h'
  s.frameworks       = 'UIKit', 'Security'
  s.requires_arc     = true
end
