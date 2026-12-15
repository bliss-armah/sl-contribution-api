import { eq } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { getDb } from '../db/index.js';
import { campaigns } from '../db/schema.js';
import { writeAudit } from '../lib/audit.js';
import {
  getCampaignById,
  getCampaignBySlug,
  listCampaigns,
  listCampaignsPage,
  uniqueSlug,
} from '../lib/campaigns.js';
import { parsePagination } from '../lib/pagination.js';
import { recentContributors } from '../lib/contributions.js';
import { ApiError, badRequest, notFound } from '../lib/errors.js';
import {
  AVATAR_MAX_BYTES,
  deleteAvatarFile,
  readAvatar,
  sniffAvatarKind,
  storeAvatar,
  stripAvatarMetadata,
} from '../lib/avatars.js';
import { rateLimitKey } from '../lib/client-ip.js';

const campaignStatusInput = z.enum(['draft', 'active', 'paused', 'closed']);

const deadlineInput = z
  .iso.datetime({ offset: true })
  .refine((value) => new Date(value).getTime() > Date.now(), {
    message: 'deadline must be in the future',
  });

const campaignFields = z.object({
  title: z.string().trim().min(3).max(120),
  story: z.string().trim().min(20),
  // Integer pesewas only; floats are rejected, never rounded.
  targetAmountPesewas: z
    .number()
    .int('targetAmountPesewas must be an integer number of pesewas')
    .positive()
    .max(Number.MAX_SAFE_INTEGER),
  deadline: deadlineInput,
  status: campaignStatusInput.optional(),
  photoUrl: z
    .union([
      z.url().refine(
        (value) =>
          value.startsWith('https://') &&
          !new URL(value).pathname.startsWith('/uploads/'),
        { message: 'photoUrl must be an https URL or an uploaded image' },
      ),
      z.string().regex(/^\/uploads\/campaigns\/[0-9a-f]{32}\.(jpg|png|webp)$/),
    ])
    .nullable()
    .optional(),
  category: z.string().trim().min(1).max(80).nullable().optional(),
});

const createCampaignBody = campaignFields.extend({
  status: campaignStatusInput.default('draft'),
});

// Not createCampaignBody.partial(): Zod keeps the status default inside
// partial(), so an empty PATCH would silently reset status to draft.
const patchCampaignBody = campaignFields.partial().refine(
  (value) => Object.keys(value).length > 0,
  { message: 'at least one field must be provided' },
);

const idParams = z.object({ id: z.uuid() });
const slugParams = z.object({ slug: z.string().min(1).max(200) });
const fileParams = z.object({ file: z.string().min(1).max(100) });

export async function campaignRoutes(app: FastifyInstance): Promise<void> {
  // ---- Public -------------------------------------------------------
  app.get('/campaigns', async () => {
    return { campaigns: await listCampaigns('public') };
  });

  app.get('/campaigns/:slug', async (request) => {
    const { slug } = slugParams.parse(request.params);
    // Draft/paused/closed campaigns are indistinguishable from missing
    // ones publicly: 404 either way.
    const campaign = await getCampaignBySlug(slug);
    if (!campaign) throw notFound('Campaign not found');
    // Latest successful contributors, privacy-masked (see
    // lib/contributions.ts): no phone/email, anonymous fully hidden.
    return {
      campaign: {
        ...campaign,
        recentContributors: await recentContributors(campaign.id),
      },
    };
  });

  // ---- Admin --------------------------------------------------------
  app.get(
    '/admin/campaigns',
    { preHandler: [app.authenticate] },
    async (request) => {
      const pagination = parsePagination(request.query);
      const { campaigns: rows, total } = await listCampaignsPage(pagination);
      return {
        campaigns: rows,
        total,
        limit: pagination.limit,
        offset: pagination.offset,
      };
    },
  );

  app.post(
    '/admin/campaigns',
    { preHandler: [app.authenticate] },
    async (request, reply) => {
      const input = createCampaignBody.parse(request.body);
      const slug = await uniqueSlug(input.title);

      const [created] = await getDb()
        .insert(campaigns)
        .values({
          slug,
          title: input.title,
          story: input.story,
          photoUrl: input.photoUrl ?? null,
          category: input.category ?? null,
          targetPesewas: input.targetAmountPesewas,
          deadline: new Date(input.deadline),
          status: input.status,
          createdByAdminId: request.user.sub,
          closedAt: input.status === 'closed' ? new Date() : null,
        })
        .returning({ id: campaigns.id });

      if (!created) throw new Error('campaign insert returned no row');

      await writeAudit(request, {
        adminId: request.user.sub,
        action: 'campaign.create',
        entityType: 'campaign',
        entityId: created.id,
        metadata: { slug, status: input.status },
      });

      const campaign = await getCampaignById(created.id);
      return reply.status(201).send({ campaign });
    },
  );

  app.patch(
    '/admin/campaigns/:id',
    { preHandler: [app.authenticate] },
    async (request) => {
      const idParsed = idParams.safeParse(request.params);
      if (!idParsed.success) throw notFound('Campaign not found');
      const input = patchCampaignBody.parse(request.body);

      // Slug is stable: a title change never regenerates it, so shared
      // links keep working.
      const [updated] = await getDb()
        .update(campaigns)
        .set({
          ...(input.title !== undefined ? { title: input.title } : {}),
          ...(input.story !== undefined ? { story: input.story } : {}),
          ...(input.photoUrl !== undefined ? { photoUrl: input.photoUrl } : {}),
          ...(input.category !== undefined ? { category: input.category } : {}),
          ...(input.targetAmountPesewas !== undefined
            ? { targetPesewas: input.targetAmountPesewas }
            : {}),
          ...(input.deadline !== undefined
            ? { deadline: new Date(input.deadline) }
            : {}),
          ...(input.status !== undefined
            ? {
                status: input.status,
                closedAt: input.status === 'closed' ? new Date() : null,
              }
            : {}),
          updatedAt: new Date(),
        })
        .where(eq(campaigns.id, idParsed.data.id))
        .returning({ id: campaigns.id });

      if (!updated) throw notFound('Campaign not found');

      await writeAudit(request, {
        adminId: request.user.sub,
        action: 'campaign.update',
        entityType: 'campaign',
        entityId: updated.id,
        metadata: { fields: Object.keys(input) },
      });

      return { campaign: await getCampaignById(updated.id) };
    },
  );

  // Campaign image upload (admin): same magic-byte + metadata-strip
  // pipeline as avatars, stored under uploads/campaigns.
  app.post(
    '/admin/campaigns/image',
    {
      preHandler: [app.authenticate],
      config: {
        rateLimit: { max: 30, timeWindow: '1 hour', keyGenerator: rateLimitKey },
      },
    },
    async (request, reply) => {
      if (!request.isMultipart()) {
        throw badRequest('Campaign image upload must be multipart/form-data');
      }
      const file = await request.file();
      if (!file) throw badRequest('No campaign image file was uploaded');
      const buffer = await file.toBuffer();
      if (file.file.truncated || buffer.length > AVATAR_MAX_BYTES) {
        throw new ApiError(
          413,
          'FILE_TOO_LARGE',
          'Campaign image must be at most 2 MB',
        );
      }
      const kind = sniffAvatarKind(buffer);
      const cleaned = kind ? stripAvatarMetadata(buffer, kind) : null;
      if (!kind || !cleaned) {
        throw new ApiError(
          415,
          'UNSUPPORTED_MEDIA_TYPE',
          'Campaign image must be a JPEG, PNG or WebP image',
        );
      }
      const photoUrl = await storeAvatar(cleaned, kind, 'campaigns');
      await writeAudit(request, {
        adminId: request.user.sub,
        action: 'campaign.image_upload',
        entityType: 'campaign_image',
        metadata: { photoUrl },
      });
      return reply.status(201).send({ photoUrl });
    },
  );

  app.delete(
    '/admin/campaigns/image/:file',
    { preHandler: [app.authenticate] },
    async (request) => {
      const { file } = fileParams.parse(request.params);
      if (!/^[0-9a-f]{32}\.(jpg|png|webp)$/.test(file)) {
        throw notFound('Campaign image not found');
      }
      const photoUrl = `/uploads/campaigns/${file}`;
      const [referenced] = await getDb()
        .select({ id: campaigns.id })
        .from(campaigns)
        .where(eq(campaigns.photoUrl, photoUrl))
        .limit(1);
      if (referenced) {
        throw new ApiError(
          409,
          'CONFLICT',
          'Image is in use by a contribution and cannot be deleted',
        );
      }
      await deleteAvatarFile(photoUrl, 'campaigns');
      if (await readAvatar(file, 'campaigns')) {
        throw new ApiError(
          502,
          'STORAGE_ERROR',
          'Image could not be deleted. Please try again.',
        );
      }
      await writeAudit(request, {
        adminId: request.user.sub,
        action: 'campaign.image_delete',
        entityType: 'campaign_image',
        metadata: { photoUrl },
      });
      return { deleted: true };
    },
  );

  app.get('/uploads/campaigns/:file', async (request, reply) => {
    const { file } = fileParams.parse(request.params);
    const image = await readAvatar(file, 'campaigns');
    if (!image) throw notFound('Campaign image not found');
    return reply
      .header('Content-Type', image.contentType)
      .header('X-Content-Type-Options', 'nosniff')
      .header('Content-Disposition', 'inline')
      .header('Content-Security-Policy', "default-src 'none'; sandbox")
      .header('Cache-Control', 'public, max-age=86400')
      .header('CDN-Cache-Control', 'no-store')
      .send(image.buffer);
  });
}
