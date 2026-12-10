# xchain node: one validator per container. Node 24 (built-in OpenSSL 3.5 with ML-DSA), no npm dependencies.
FROM node:24-slim
WORKDIR /app
COPY . .
ENV NODE_ENV=production \
    XCHAIN_P2P_HOST=0.0.0.0 \
    XCHAIN_P2P_PORT=9001 \
    XCHAIN_KEEP_VOTES=5000
# data/ holds the chain and the validator key; keystore/ holds encrypted wallets. Mount both as volumes.
VOLUME ["/app/data", "/app/keystore"]
EXPOSE 9001
CMD ["sh", "start.sh"]
