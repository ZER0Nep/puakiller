FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc
RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc-mingw-w64-x86-64-posix python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add x86_64-pc-windows-gnu \
    && rustup component add rustfmt clippy
WORKDIR /work
ENV CARGO_HOME=/work/.cargo-cache
ENV CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
ENV SOURCE_DATE_EPOCH=1796687665
