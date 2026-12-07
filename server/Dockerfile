FROM node:22-alpine
WORKDIR /app
COPY hub.js ./hub.js
RUN mkdir -p /data && chown node:node /data
USER node
ENV KEYHOLD_DATA=/data PORT=8787
VOLUME /data
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8787/healthz || exit 1
CMD ["node", "hub.js"]
