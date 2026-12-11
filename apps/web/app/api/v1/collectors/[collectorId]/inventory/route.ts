import { bridgeCollectorContact } from '../../../../../../lib/collector-bridge.ts';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

export function POST(request: Request): Promise<Response> {
  return bridgeCollectorContact(request);
}
