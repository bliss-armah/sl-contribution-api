import type { FastifyReply, FastifyRequest } from 'fastify';
import { ZodError } from 'zod';

/**
 * Consistent error shape for every failure the API returns:
 *   { error: { code, message, details? } }
 * Stack traces and internal messages never reach clients.
 */
export class ApiError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(statusCode: number, code: string, message: string, details?: unknown) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

export const badRequest = (message: string, details?: unknown): ApiError =>
  new ApiError(400, 'BAD_REQUEST', message, details);
export const unauthorized = (message = 'Authentication required'): ApiError =>
  new ApiError(401, 'UNAUTHORIZED', message);
export const notFound = (message = 'Not found'): ApiError =>
  new ApiError(404, 'NOT_FOUND', message);
export const conflict = (code: string, message: string): ApiError =>
  new ApiError(409, code, message);
export const badGateway = (code: string, message: string): ApiError =>
  new ApiError(502, code, message);
export const serviceUnavailable = (code: string, message: string): ApiError =>
  new ApiError(503, code, message);

interface ErrorBody {
  error: { code: string; message: string; details?: unknown };
}

function body(code: string, message: string, details?: unknown): ErrorBody {
  return details === undefined
    ? { error: { code, message } }
    : { error: { code, message, details } };
}

export function errorHandler(
  error: unknown,
  request: FastifyRequest,
  reply: FastifyReply,
): void {
  if (error instanceof ApiError) {
    void reply
      .status(error.statusCode)
      .send(body(error.code, error.message, error.details));
    return;
  }

  if (error instanceof ZodError) {
    const details = error.issues.map((issue) => ({
      field: issue.path.join('.') || '(body)',
      message: issue.message,
    }));
    void reply
      .status(400)
      .send(body('VALIDATION_ERROR', 'Request validation failed', details));
    return;
  }

  const statusCode =
    typeof error === 'object' && error !== null && 'statusCode' in error
      ? Number((error as { statusCode: unknown }).statusCode)
      : undefined;

  if (statusCode === 429) {
    void reply
      .status(429)
      .send(body('RATE_LIMITED', 'Too many requests, please try again later'));
    return;
  }
  if (statusCode === 400) {
    // e.g. malformed JSON body. Fastify's message is safe and generic.
    void reply.status(400).send(body('BAD_REQUEST', 'Malformed request body'));
    return;
  }
  if (statusCode === 401) {
    void reply.status(401).send(body('UNAUTHORIZED', 'Authentication required'));
    return;
  }
  if (statusCode === 404) {
    void reply.status(404).send(body('NOT_FOUND', 'Not found'));
    return;
  }
  if (statusCode === 413) {
    // e.g. avatar upload over the multipart file-size limit.
    void reply
      .status(413)
      .send(body('FILE_TOO_LARGE', 'Uploaded file is too large'));
    return;
  }
  if (statusCode === 415) {
    void reply
      .status(415)
      .send(body('UNSUPPORTED_MEDIA_TYPE', 'Unsupported media type'));
    return;
  }

  request.log.error({ err: error }, 'unhandled error');
  void reply
    .status(500)
    .send(body('INTERNAL_ERROR', 'Something went wrong. Please try again.'));
}

export function notFoundHandler(
  _request: FastifyRequest,
  reply: FastifyReply,
): void {
  void reply.status(404).send(body('NOT_FOUND', 'Not found'));
}
