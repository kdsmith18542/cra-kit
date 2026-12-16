# OSS-Fuzz integration

This directory contains the OSS-Fuzz project files for cra-kit:

- `project.yaml` — project metadata (C, libFuzzer, address/undefined sanitizers, x86_64).
- `Dockerfile` — clones the repository into the OSS-Fuzz base builder image.
- `build.sh` — builds `fuzz_map`, `fuzz_vuln` and `fuzz_sig` into `$OUT` and packages the committed seed corpora as `*_seed_corpus.zip`.

To submit cra-kit to OSS-Fuzz, copy this directory to `projects/cra-kit` in a fork of `google/oss-fuzz` (replacing the `build.sh` source copy as appropriate) and open a pull request. The script also works outside the OSS-Fuzz container: set `CC`, `CXX`, `OUT` and `LIB_FUZZING_ENGINE` (the CI `fuzz` workflow validates the build on every push).

The fuzz targets are the same ones run by `.github/workflows/fuzz.yml`, `fuzz-nightly.yml` and `fuzz-weekly.yml`.
