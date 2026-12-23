FROM nginx:1.27-alpine

COPY nginx.conf /etc/nginx/lab/nginx.conf
COPY nginx-hardened.conf /etc/nginx/lab/nginx-hardened.conf
COPY docker-entrypoint.sh /docker-entrypoint-lab.sh
COPY index.html /usr/share/nginx/html/index.html
COPY css /usr/share/nginx/html/css
COPY js /usr/share/nginx/html/js

RUN chmod +x /docker-entrypoint-lab.sh

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=5s --retries=8 \
    CMD wget -qO- http://127.0.0.1:8080/ >/dev/null || exit 1

ENTRYPOINT ["/docker-entrypoint-lab.sh"]
