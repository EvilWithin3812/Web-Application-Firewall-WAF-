FROM node:22-alpine

WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

COPY . .
ENV PORT=8080
ENV TARGET=http://target:9000
EXPOSE 8080

CMD ["node", "server.js"]
