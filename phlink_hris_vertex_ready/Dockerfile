
# Simple Node app container
FROM node:18-alpine
WORKDIR /usr/src/app
COPY package.json package-lock.json* ./
RUN npm ci --production
COPY . .
RUN mkdir -p /usr/src/app/data
EXPOSE 8080
CMD ["node", "index.js"]
