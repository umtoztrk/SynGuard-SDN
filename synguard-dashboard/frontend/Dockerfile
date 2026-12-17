# 1. Build the static files
FROM node:24-alpine AS build
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY . .

# Address of the backend as seen from the browser. It is compiled into the files.
ARG VITE_API_URL=http://localhost:3001
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build

# The browser may only talk to this one backend (REST and WebSocket)
RUN sed -i "s#__API_URL__#${VITE_API_URL}#; s#__WS_URL__#$(echo "$VITE_API_URL" | sed 's/^http/ws/')#" nginx.conf

# 2. Serve them. The Vite development server must not face a network: it can be
#    abused to read files and run code (see docs/security/SECURITY_REVIEW.md).
FROM nginxinc/nginx-unprivileged:alpine
COPY --from=build /app/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 5173
