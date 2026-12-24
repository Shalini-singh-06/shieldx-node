import type { PipeTransform } from '@nestjs/common';
import {
  parseSecurityEventBatch,
  type SecurityEventBatch,
} from '@shieldx/security-contracts';
import { ZodError } from 'zod';
import { errors } from '../../common/errors/app-exception';

/**
 * Parses a v2 batch, rejects duplicate event ids inside it and maps contract
 * failures onto the standard 422 validation envelope.
 */
export class EventBatchPipe implements PipeTransform<unknown, SecurityEventBatch> {
  transform(value: unknown): SecurityEventBatch {
    try {
      return parseSecurityEventBatch(value);
    } catch (error) {
      if (error instanceof ZodError) {
        throw errors.validation(
          error.issues.map((issue) => ({
            path: issue.path.join('.') || '(root)',
            message: issue.message,
          })),
        );
      }
      throw error;
    }
  }
}
