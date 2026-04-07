# ghidra-pdiff-correlator

[![GitHub release](https://img.shields.io/github/v/release/clearbluejar/ghidra-pdiff-correlator?style=for-the-badge)](https://github.com/clearbluejar/ghidra-pdiff-correlator/releases)
[![GitHub stars](https://img.shields.io/github/stars/clearbluejar/ghidra-pdiff-correlator?style=for-the-badge)](https://github.com/clearbluejar/ghidra-pdiff-correlator/stargazers)

A Ghidra Version Tracking correlator that computes per-basic-block mnemonic similarity with stack frame analysis. Designed for **patch diffing** workflows where you need a correlator-independent measure of how structurally similar two functions actually are.

Successor to [ghidra-patchdiff-correlator](https://github.com/clearbluejar/ghidra-patchdiff-correlator).

## Features

- **Combined similarity score** -- 95% basic-block mnemonic hash similarity + 5% stack frame size similarity
- **Compiler-reorder tolerant** -- mnemonics within each basic block are sorted before hashing
- **Stack-aware** -- detects differences in local variable allocation even when mnemonic sequences are identical
- **Lazy hashing** -- function hashes are computed once and cached during correlation
- **Auto-build** -- GitHub Actions builds a new release ZIP for every Ghidra release

## How It Works

For each function pair the correlator:

1. Splits each function into basic blocks
2. Hashes the mnemonics within each block (sorted to tolerate compiler instruction reordering)
3. Combines per-block hashes into a function fingerprint
4. Compares fingerprints via sorted-merge counting (mnemonic similarity)
5. Computes stack frame size ratio (stack similarity)
6. Returns `0.95 * mnemonic_score + 0.05 * stack_score`

## Install

1. Download the ZIP from [Releases](https://github.com/clearbluejar/ghidra-pdiff-correlator/releases) matching your Ghidra version
2. In Ghidra: **File > Install Extensions...**
3. Click the **+** button and select the downloaded ZIP
4. Restart Ghidra

## Usage

### Recommended Workflow

1. Open a Version Tracking session
2. Run built-in correlators first (Exact Symbol Name, Exact Function Instructions, etc.)
3. Accept the matches you want to analyze further
4. Run **PDiff Basic Block Mnemonic Match** with "Only match accepted matches" enabled
5. Sort by the Similarity score to find the most/least changed functions

### Options

| Option | Default | Description |
|--------|---------|-------------|
| Minimum similarity threshold | 0.0 | Only create matches above this score |
| Minimum confidence threshold | 0.0 | Filter by confidence (10.0 = names match, 1.0 = don't) |
| Symbol names must match | false | Require matching symbol names |
| Ignore undefined symbols | true | Skip `FUN_` prefixed functions |
| Only match accepted matches | true | Only score previously accepted match pairs |

## Build

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
cd PdiffCorrelator
gradle
```

The built extension ZIP will be in `PdiffCorrelator/dist/`.

## Background

Ghidra's built-in correlators produce similarity scores that reflect each correlator's matching algorithm, not actual structural similarity. The Symbol Name correlator assigns 1.0 when names match even if the functions differ. Reference-based correlators are sensitive to address offsets.

This correlator provides an objective structural similarity metric based on what the functions actually do at the basic-block level -- useful for prioritizing which matches to review when patch diffing.

See also: [NationalSecurityAgency/ghidra#5859](https://github.com/NationalSecurityAgency/ghidra/issues/5859)

## License

Apache License 2.0
