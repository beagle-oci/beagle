# The demo in the README, recorded with vhs (https://github.com/charmbracelet/vhs).
# Run `make demo-gif`: hack/demo-gif.sh starts a registry, seeds the demo
# content into bin/demo-gif and plays this tape from the repository root.

Output docs/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 720
Set Padding 12
Set TypingSpeed 90ms
Set CursorBlink false

Hide
Type "DOCKER_CONFIG=bin/demo-gif ./bin/beagle --config bin/demo-gif/config.yaml"
Enter
Sleep 3s
Show

# The tags of demo/app: signatures verified, attachments counted.
Sleep 3s

# Everything attached to v1.0.0.
Down 2
Sleep 700ms
Type "r"
Sleep 3.5s

# The SPDX SBOM, filtered to one package.
Type "/spdx"
Enter
Sleep 800ms
Type "v"
Sleep 2.5s
Type "/musl"
Enter
Sleep 2s
Escape
Escape
Escape
Sleep 800ms

# A signed CycloneDX attestation from Trivy: packages, then findings.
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
Escape
Escape
Sleep 800ms

# Contexts from the config file: here the docs team signs its own repository.
Type ":ctx"
Enter
Sleep 2s
Down
Enter
Sleep 3.5s
