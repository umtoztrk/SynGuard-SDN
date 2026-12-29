# Debian 13: the prebuilt sqlite3 binary needs glibc 2.38 or newer, so no compiler is required
FROM node:24-trixie-slim
WORKDIR /app

# Install exactly what package-lock.json lists, without development tools
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY . .

ENV NODE_ENV=production
# Inside the container. Compose decides on which address of the host the port is published.
ENV LISTEN_ADDRESS=0.0.0.0
EXPOSE 3001

# ./db_data is a bind mount that is often owned by root on the host. Take ownership
# of it first, then run the server itself as the unprivileged "node" user. The database
# holds password hashes, so other users of the host must not be able to read it.
CMD ["sh", "-c", "umask 077 && mkdir -p db_data && chown -R node:node db_data && find db_data -type f -exec chmod 600 {} + && exec setpriv --reuid=node --regid=node --init-groups node server.js"]
