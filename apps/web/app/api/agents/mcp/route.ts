import { bridgeAgentMcp, readAgentMcpBridgeConfig } from '../../../../lib/agent-mcp-bridge.ts';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

async function handle(request: Request): Promise<Response> {
  return bridgeAgentMcp(request, readAgentMcpBridgeConfig());
}

export const POST = handle;
export const GET = handle;
export const PUT = handle;
export const PATCH = handle;
export const DELETE = handle;
export const OPTIONS = handle;
export const HEAD = handle;
