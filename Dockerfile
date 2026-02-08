# Unified security scanner: Python app + dnsx + httpx
# Python 3.9 base, then install Go and ProjectDiscovery tools.
FROM python:3.9-slim

# Install Go (required to build/install dnsx and httpx)
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

ENV GOROOT=/usr/local/go
ENV GOPATH=/go
ENV PATH="${GOROOT}/bin:${GOPATH}/bin:${PATH}"

# Install Go 1.24+ (dnsx needs go1.21; httpx requires go1.24)
ARG GO_VERSION=1.24.2
RUN curl -sL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" | tar -C /usr/local -xzf -

# Install ProjectDiscovery dnsx and httpx into $GOPATH/bin (so they are on PATH)
RUN go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    && go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Application code and Python deps
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py dashboard.py ./

# Default: run the scanner (override in compose for dashboard)
# Scanner expects: python main.py /data/hosts.txt /data
# Binaries are at /go/bin/dnsx and /go/bin/httpx (on PATH)
ENV RESULTS_FILE=/data/results.json
CMD ["python", "main.py", "/data/hosts.txt", "/data"]
