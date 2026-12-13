# Pi-hole's official image with Pi-hole Plus built in. docker-compose.yml shows how to run it.
ARG PIHOLE_TAG=latest
FROM pihole/pihole:${PIHOLE_TAG}
RUN apk add --no-cache python3 py3-cryptography openssl nodejs tar
COPY backend /opt/pihole-plus/backend
COPY web /opt/pihole-plus/web
COPY blockpage /opt/pihole-plus/blockpage
COPY apply.sh docker/start.sh /opt/pihole-plus/
RUN chmod 755 /opt/pihole-plus/apply.sh /opt/pihole-plus/start.sh && mkdir -p /opt/pihole-plus/web/fonts \
 && for f in hebrew latin; do curl -fsSL -o /opt/pihole-plus/web/fonts/heebo-$f.woff2 \
      "https://cdn.jsdelivr.net/npm/@fontsource-variable/heebo@5.2.5/files/heebo-$f-wght-normal.woff2" || true; done
ENV PIHOLE_PLUS_CONTAINER=1
VOLUME /etc/pihole-plus
ENTRYPOINT ["/opt/pihole-plus/start.sh"]
