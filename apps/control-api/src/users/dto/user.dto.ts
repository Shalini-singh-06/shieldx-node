import { MembershipRole, MembershipStatus } from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema } from '../../common/tenancy/scoped.helpers';

export const userQuerySchema = listQuerySchema.extend({
  role: z.nativeEnum(MembershipRole).optional(),
  status: z.nativeEnum(MembershipStatus).optional(),
});

export type UserQuery = z.infer<typeof userQuerySchema>;
