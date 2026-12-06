# Architecture

The Rust workspace separates the public facade, the native C ABI and the CLI. The facade owns key types, validation and provider selection. Private keys remain in provider-managed objects. The C ABI represents them as opaque handles. The header-only C++ SDK manages those handles with move-only RAII and exposes status-based operations. CLI commands call the safe Rust facade.

Public wire bytes follow the underlying standard. Import always names the algorithm explicitly. Application protocols must authenticate the suite and version in their transcript or envelope. Transport negotiations and encrypted storage use independently specified constructions as they are added.

See [provider decision](docs/adr/0001-provider.md), [threat model](docs/threat-model.md) and [implementation plan](docs/roadmap.md).
