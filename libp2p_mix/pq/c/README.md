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

## mldsa-native (`vendor/mldsa-native`, `pq/signed-mix-records` only)

https://github.com/pq-code-package/mldsa-native at commit
`8f9223df5fc1c5aabd5fbba524b23c36c16eaaf9`. Licence: Apache-2.0 OR ISC OR MIT.
Only the C backend in its `mldsa/` directory is built.

- `mix_mldsa_config.h` is upstream's default config with four changes:
  `MLD_CONFIG_MULTILEVEL_BUILD`, `MLD_CONFIG_NAMESPACE_PREFIX mldsa`,
  `MLD_CONFIG_INTERNAL_API_QUALIFIER static` and `MLD_CONFIG_NO_RANDOMIZED_API`
  (randomness always comes from the caller).
- `mldsa_native_all.c` builds ML-DSA-65 and ML-DSA-87 as one compilation unit.
