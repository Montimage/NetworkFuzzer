FROM ubuntu:22.04

LABEL org.opencontainers.image.source="https://github.com/Montimage/NetworkFuzzer" \
      org.opencontainers.image.description="RL + rule-based network protocol fuzzer (DICOM, 5G SBI/NGAP/PFCP/GTP-U)" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive
ENV INSTALL_DIR=/opt/mmt/networkfuzzer

# System deps for the C engine (mmt-dpi build) + the Python RL stack.
# iproute2/procps: liveness/crash probes (ss/pgrep); lcov: optional gcov coverage.
RUN apt-get update && apt-get install --yes \
        gnupg ca-certificates curl wget git gcc g++ make python3 python3-pip tcpdump \
        iproute2 procps lcov \
        libxml2-dev libpcap-dev libconfuse-dev libsctp-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /tmp

# Clone and build MMT-DPI
RUN git clone --depth 1 --branch main https://github.com/Montimage/mmt-dpi.git && \
    cd mmt-dpi/sdk && \
    make -j2 && make install && ldconfig && \
    cd /tmp && rm -rf mmt-dpi

# Install PyTorch CPU-only version first (prevents CUDA dependencies)
RUN pip3 install --no-cache-dir torch>=2.0.0 --index-url https://download.pytorch.org/whl/cpu

# Copy requirements.txt and install remaining Python dependencies
COPY utils/requirements.txt /tmp/requirements.txt
RUN pip3 install --no-cache-dir -r /tmp/requirements.txt && \
    rm /tmp/requirements.txt

# Copy application source code
COPY . ${INSTALL_DIR}
WORKDIR ${INSTALL_DIR}

# Build NetworkFuzzer (C engine) and compile sample rules
RUN make -j2 && make sample-rules && chmod +x docker-entrypoint.sh

# Entry point dispatches RL vs rule-based fuzzing for any protocol via env vars
# (ALGO/PROTOCOL/TARGET_HOST/…). Defaults to idle so you can exec in and run
# commands by hand. See docker-entrypoint.sh and README "Docker / Kubernetes".
ENTRYPOINT ["/opt/mmt/networkfuzzer/docker-entrypoint.sh"]
