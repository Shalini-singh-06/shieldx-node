import { z } from 'zod';

export const gatewayHealthStatusSchema = z.enum([
  'HEALTHY',
  'DELAYED',
  'OFFLINE',
  'UNKNOWN',
]);

export const gatewayHealthQuerySchema = z.object({
  status: gatewayHealthStatusSchema.optional(),
  search: z.string().trim().min(1).max(128).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

export const gatewayHeartbeatSchema = z.object({
  organizationId: z.string().uuid('organizationId must be a UUID'),
  gatewayId: z.string().trim().min(1).max(128),
  gatewayVersion: z.string().trim().min(1).max(64).optional(),
  /**
   * The gateway's own clock. It is accepted for diagnostics but never used as
   * the health signal: only the server receive time is trusted.
   */
  sentAt: z.string().datetime({ offset: true }).optional(),
});

export type GatewayHealthQuery = z.infer<typeof gatewayHealthQuerySchema>;
export type GatewayHeartbeatInput = z.infer<typeof gatewayHeartbeatSchema>;
export type GatewayHealthStatusFilter = z.infer<typeof gatewayHealthStatusSchema>;
