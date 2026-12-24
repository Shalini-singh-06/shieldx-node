import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

export const createNotificationSchema = z.object({
  userId: uuidSchema.nullable().optional(),
  type: z.string().trim().min(1).max(64).default('system'),
  title: z.string().trim().min(1).max(240),
  body: z.string().trim().max(20000).default(''),
});

export const notificationQuerySchema = listQuerySchema.extend({
  type: z.string().trim().max(64).optional(),
  unread: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

export type CreateNotificationInput = z.infer<typeof createNotificationSchema>;
export type NotificationQuery = z.infer<typeof notificationQuerySchema>;
