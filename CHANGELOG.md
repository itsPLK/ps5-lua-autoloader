# Changelog

## v1.3.0
- **Relapse Kernel Exploit**:
    - KASLR leak now works fully offline — no active network interface required.
    - Relapse is now the default exploit on FW 7.00–13.60 regardless of network state (except 9.05, which uses **Lapse**).
    - **UMTX** remains the exploit for FW below 7.00.
- **Dependency Updates**:
    - Updated [elfldr](https://github.com/itsPLK/ps5-elfldr) to `v0.28-8e1af35`.
    - Updated [ps5-unified-autoloader](https://github.com/itsPLK/ps5-unified-autoloader) to `v0.1.8-eb06156`.
        - Includes bundled [Payload Manager](https://github.com/itsPLK/ps5-payload-manager) v0.6.6.

## v1.2.1
- **Unified Autoloader**:
    - Updated [ps5-unified-autoloader](https://github.com/itsPLK/ps5-unified-autoloader) to `v0.1.7-abc3b82`.
        - Adds support for 2 more games: *Tonari ni Kanojo no Iru Shiawase Curious Queen* (CUSA19555) and *Tonari ni Kanojo no Iru Shiawase Two Farce* (CUSA09825).

## v1.2
- **Relapse Kernel Exploit**:
    - Added [Relapse](https://github.com/notmaj0r/remote_lua_loader) kernel exploit ported to Lua by [notmaj0r](https://github.com/notmaj0r).
    - Preferred exploit for FW 7.00–13.60 (except 9.05) when an active network connection (Wi-Fi or Ethernet) is detected.
    - Automatically falls back to **UMTX** (FW ≤ 7.61) or **Lapse** (FW ≤ 10.01) if no active network interface is detected.
    - Integrated [ps5-kexp](https://github.com/itsPLK/ps5-kexp) shellcode loader to execute kernel r/w initialization and hand off to elfldr.
- **Unified Autoloader**:
    - Transitioned to [ps5-unified-autoloader](https://github.com/itsPLK/ps5-unified-autoloader) (which internally handles `autoload.txt` config parsing and payload manager fallback).
    - Simplified `autoload.lua` to launch `elfldr` and deliver the unified autoloader payload.
    - Added port check (`is_port_open(9021)`) to prevent elfldr crashing on consecutive runs.
- **Dependency & Build Updates**:
    - Updated [elfldr](https://github.com/itsPLK/ps5-elfldr) to `v0.27-b57d0e9`.
    - Updated [ps5-kexp](https://github.com/itsPLK/ps5-kexp) to `v0.8-24cf6e5`.
    - Updated [ps5-unified-autoloader](https://github.com/itsPLK/ps5-unified-autoloader) to `v0.1.6-e7093cd` (includes bundled Payload Manager v0.6.3).
    - Updated dependency download script (`scripts/download_deps.sh`) to download release assets matching pinned submodule revisions.

## v1.1
- **Payload Manager (New Default ELF)**: It handles payload loading after the game app is closed, improving the stability of payloads like **etaHEN** and **kstuff**.
    - **Note on Compatibility**: Your existing autoload configurations will continue to work as they did before.
    - **Note on Usage**: If you choose to use Payload Manager, it should be the **only** item listed in your `autoload.txt`.
- **Custom ELF Loader**: The default `elfldr` now only accepts connections from the PS5 itself (localhost). This improves security by preventing other devices on your network from sending payloads to your console.
    - **Note**: You can still use a standard `elfldr` if you need to send payloads from other devices. See the **Additional Info** section in [README.md](README.md) for instructions.

## v1.0
[Full Changelog](https://github.com/itsPLK/ps5-lua-autoloader/compare/v0.9...v1.0)


## v0.9
[Full Changelog](https://github.com/itsPLK/ps5-lua-autoloader/compare/v0.8.1...v0.9)

## v0.8.1
[Full Changelog](https://github.com/itsPLK/ps5-lua-autoloader/compare/v0.8...v0.8.1)

## v0.8
[Full Changelog](https://github.com/itsPLK/ps5-lua-autoloader/compare/v0.7...v0.8)

## v0.7
- Added lapse exploit for fw above 7.61, up to 10.01 (currently unstable)
- Uses new savedata autoload method
- Added support for few more games
- Added web-menu as default payload

[Full Changelog](https://github.com/itsPLK/ps5-lua-autoloader/compare/v0.6...v0.7)
