FROM node:20.20.2-alpine AS build

WORKDIR /repo

COPY package.json package-lock.json tsconfig.base.json ./
COPY apps/control-api/package.json apps/control-api/package.json
COPY apps/event-processor/package.json apps/event-processor/package.json
COPY packages/shared-types/package.json packages/shared-types/package.json
COPY packages/database/package.json packages/database/package.json
COPY packages/security-contracts/package.json packages/security-contracts/package.json
COPY packages/observability/package.json packages/observability/package.json
COPY packages/event-pipeline/package.json packages/event-pipeline/package.json

ENV PRISMA_SKIP_POSTINSTALL_GENERATE=true
RUN npm ci

COPY packages ./packages
COPY apps/event-processor ./apps/event-processor

RUN npm run build:packages && npm run build -w @shieldx/event-processor

FROM node:20.20.2-alpine AS runtime

ENV NODE_ENV=production
WORKDIR /repo

COPY --from=build --chown=node:node /repo ./

USER node

EXPOSE 3001

CMD ["node", "apps/event-processor/dist/main.js"]
