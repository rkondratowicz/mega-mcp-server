# Stage 1: Build whisper.cpp CLI and download ggml-base.bin
FROM debian:bookworm-slim AS whisper-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    cmake \
    curl \
    g++ \
    git \
    make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN git clone --depth 1 https://github.com/ggml-org/whisper.cpp.git /build/whisper.cpp \
    && cmake -S /build/whisper.cpp -B /build/whisper.cpp/build \
      -DCMAKE_BUILD_TYPE=Release \
      -DGGML_NATIVE=OFF \
      -DBUILD_SHARED_LIBS=OFF \
      -DWHISPER_BUILD_EXAMPLES=ON \
      -DWHISPER_BUILD_TESTS=OFF \
    && cmake --build /build/whisper.cpp/build --target whisper-cli -j"$(nproc)" \
    && mkdir -p /models \
    && curl -fsSL -o /models/ggml-tiny.en-q5_1.bin \
      https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-tiny.en-q5_1.bin

# Stage 2: Minimal Node.js runtime with ffmpeg + whisper-cli
FROM node:22-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    ffmpeg \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=whisper-builder /build/whisper.cpp/build/bin/whisper-cli /usr/local/bin/whisper-cli
COPY --from=whisper-builder /models/ggml-tiny.en-q5_1.bin /app/models/ggml-tiny.en-q5_1.bin

WORKDIR /app
COPY package.json ./
COPY src ./src

RUN mkdir -p /app/data

ENV NODE_ENV=production
ENV PORT=8080
ENV DATA_DIR=/app/data
ENV WHISPER_BIN=/usr/local/bin/whisper-cli
ENV WHISPER_MODEL=/app/models/ggml-tiny.en-q5_1.bin

EXPOSE 8080

CMD ["node", "src/server.mjs"]
