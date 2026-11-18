FROM lukemathwalker/cargo-chef:0.1.78-rust-1.98.1-bookworm AS chef
WORKDIR /src

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json --package factory-board
COPY . .
RUN cargo build --release --locked --package factory-board

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/factory-board /factory-board
USER 65532:65532
ENV LISTEN_ADDR=0.0.0.0:8090
EXPOSE 8090
ENTRYPOINT ["/factory-board"]
