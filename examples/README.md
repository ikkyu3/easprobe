# Examples

| File | Use |
|---|---|
| `profile.toml` | Non-secret default settings: `easprobe folders --config examples/profile.toml` |
| `foldersync.xml` | `easprobe encode examples/foldersync.xml --hex`, or `easprobe request --cmd FolderSync --xml examples/foldersync.xml ...` |
| `provision-initial.xml` | Encode/inspect the provisioning request offline. |
| `sync-getchanges.xml` | Template for a hand-crafted read-only Sync request (fill in the placeholders first). |

All host names use the reserved `.example` domain.
