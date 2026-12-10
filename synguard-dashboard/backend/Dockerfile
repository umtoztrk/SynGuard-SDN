FROM node:20-slim
WORKDIR /app

# Copy the backend sources
COPY . .

# Remove any host-installed dependencies so native modules are rebuilt for the container
RUN rm -rf node_modules package-lock.json

# Build tools needed to compile native modules (e.g. sqlite3)
RUN apt-get update && apt-get install -y python3 make g++ && rm -rf /var/lib/apt/lists/*

# Install dependencies inside the container
RUN npm install --build-from-source

EXPOSE 3001
CMD ["npm", "start"]
