# The demo in the README, recorded with vhs (https://github.com/charmbracelet/vhs).
# Run `make demo-gif`: hack/demo-gif.sh starts a registry, seeds the demo
# content into bin/demo-gif and plays this tape from the repository root.

Output docs/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 720
Set Padding 12
Set TypingSpeed 80ms
Set CursorBlink false

Hide
Type "DOCKER_CONFIG=bin/demo-gif ./bin/beagle --config bin/demo-gif/config.yaml"
Enter
Sleep 3s
Show

# The tags of demo/app: signatures verified, attachments counted.
Sleep 3s

# Everything attached to v1.0.0: cosign and Notation signatures, SBOMs,
# attestations, a scan report and VEX.
Down 2
Sleep 700ms
Type "r"
Sleep 3.5s
# The still for directory listings such as Terminal Trove.
Screenshot docs/screenshot.png

# A signed CycloneDX attestation from Trivy: packages, then the findings
# with the VEX statements that apply to them.
Type "/cyclonedx"
Enter
Sleep 800ms
Type "v"
Sleep 2s
Tab
Sleep 3.5s
Escape
Escape
Escape
Sleep 1s

# Ready-made commands: verify v1.0.0 with cosign like beagle did, copied.
Type "C"
Sleep 1.5s
Down 3
Sleep 2.5s
Enter
Sleep 2s

# A Helm chart: its files, a file, the values with their docs, the
# dependencies.
Type ":repo demo/chart"
Enter
Sleep 1.5s
Down
Sleep 600ms
Type "v"
Sleep 2.5s
Type "/values.yaml"
Enter
Sleep 600ms
Enter
Sleep 2.5s
Escape
Escape
Sleep 500ms
Tab
Sleep 2.5s
Tab
Sleep 2.5s
Escape
Escape
Sleep 1s

# Compare two releases: mark v0.9.0, press d on v1.0.0.
Up
Sleep 500ms
Space
Sleep 1s
Down
Sleep 500ms
Type "d"
Sleep 3s
Tab
Sleep 1.5s
Enter
Sleep 2s
Tab
Sleep 2.5s
Tab
Sleep 3s
