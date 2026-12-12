import type { MailboxDO } from "../src/do/mailbox.ts";
import type { IngressQueueMessage } from "../src/ingress/store.ts";

declare global {
  namespace Cloudflare {
    interface Env {
      readonly MAILBOX_DO: DurableObjectNamespace<MailboxDO>;
      readonly RAW_BUCKET: R2Bucket;
      readonly QUARANTINE_BUCKET: R2Bucket;
      readonly INGRESS_QUEUE: Queue<IngressQueueMessage>;
      readonly DIRECTORY_URL: string;
      readonly TRUSTED_SERVICE_DIDS?: string | undefined;
      readonly TRUSTED_DELEGATION_ROOTS?: string | undefined;
      readonly ALLOWED_MAILBOXES?: string | undefined;
    }
  }
}

export {};
