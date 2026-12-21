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
