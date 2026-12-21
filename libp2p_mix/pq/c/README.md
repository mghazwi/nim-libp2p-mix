# C glue for the post-quantum libraries

The C libraries themselves are **git submodules** under `vendor/`, pinned to
an exact upstream commit and not modified. Fetch them with

    git submodule update --init

(or clone with `--recurse-submodules`). The files in this directory are the
only C written for this repository.

## mlkem-native (`vendor/mlkem-native`, on every `pq/*` branch)

https://github.com/pq-code-package/mlkem-native at commit
`0f6924149d0574e846bc953b191242675be690b7`. Licence: Apache-2.0 OR ISC OR MIT.
Only the C backend in its `mlkem/` directory is built.

- `mix_mlkem_config.h` is upstream's monolithic multilevel example config with
  `MLK_CONFIG_NO_RANDOMIZED_API` enabled: randomness always comes from the
  caller (a Nim `Rng`).
- `mlkem_native_all.c` builds ML-KEM-768 and ML-KEM-1024 as one compilation
  unit.

## highctidh (`vendor/highctidh`, `pq/nike-ctidh` only)

https://codeberg.org/vula/highctidh at tag `v1.0.2024060500` (commit
`ca7d93363eb4778aec864347aab00acdb9d4b1d6`). This is the CTIDH implementation
Katzenpost uses through `github.com/katzenpost/hpqc`. Licence: public domain.

- `mix_ctidh.c` is a small byte-oriented wrapper (key generation from a
  caller-supplied RNG callback, validation, and the group action without
  validation), so that the Nim binding does not depend on the layout of
  upstream's structs.

The build is driven from `libp2p_mix/pq/ctidh.nim`, which compiles the files
of upstream's `src/` directory for one field size with the defines upstream's
Makefile uses:

    -DBITS=<512|1024|2048>
    -D'NAMESPACEBITS(x)=highctidh_<BITS>_##x' -D'NAMESPACEGENERIC(x)=highctidh_##x'
    -DHIGHCTIDH_PORTABLE=<0|1> -DGETRANDOM -fwrapv

Differences from upstream's own build
- `HIGHCTIDH_PORTABLE=0` (x86-64 assembly: `uintbigNNN.S`, `fpNNN.S`) is the
  default on x86-64 Linux; `-d:mixCtidhBackend=portable` selects the
  fiat-crypto C (`fp2fiat.c`, `fiat_pNNN.c`). Upstream's Makefile and Go
  binding default to the portable code.
- The assembly files are assembled with `-Wa,--noexecstack` because they carry
  no `.note.GNU-stack` section.
- No `-march=native`: the assembly needs BMI2 (MULX) and ADX at run time
  whatever the compiler flags; without `-mavx2` upstream's `int32_sort.c` falls
  back to its portable sorting network (used in key generation only).
- `steps_untuned.c` is used (upstream's default, also what its Go binding
  builds). Upstream can generate machine-tuned `steps` tables with its
  `tunecycles`/`tunemults` programs; that was not done here.
- Upstream's `assert`s stay enabled.
- The 2048-bit field is only wired up for the assembly backend.
