import { open, stat } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import {
  encodeRuntimeHistoryReceipt,
  encodeRuntimeRetirementBundle,
  readRuntimeHistory,
  readRuntimeRetirementBundle,
  RUNTIME_HISTORY_RECEIPT_MAX_BYTES,
  RUNTIME_RETIREMENT_BUNDLE_MAX_BYTES,
  verifyRuntimeHistory,
} from '../apps/web/lib/runtime-history.ts';

const options = {
  file: { type: 'string' },
  organisation: { type: 'string' },
  collector: { type: 'string' },
  snapshot: { type: 'string' },
  manifest: { type: 'string' },
  projection: { type: 'string' },
  retirement: { type: 'string' },
};

async function readBoundedFile(path, maximum) {
  const info = await stat(path);
  if (!info.isFile() || info.size === 0 || info.size > maximum) return null;
  const handle = await open(path, 'r');
  const bytes = Buffer.alloc(maximum + 1);
  try {
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (bytesRead === 0) return offset > 0 ? bytes.subarray(0, offset) : null;
      offset += bytesRead;
    }
    return null;
  } finally {
    await handle.close();
  }
}

try {
  const { values } = parseArgs({ options });
  if (Object.keys(options).some(name => name !== 'retirement' && !values[name])) throw new Error('Missing expected receipt identity');
  const bytes = await readBoundedFile(values.file, values.retirement === undefined
    ? RUNTIME_HISTORY_RECEIPT_MAX_BYTES : RUNTIME_RETIREMENT_BUNDLE_MAX_BYTES);
  if (!bytes) throw new Error('Invalid receipt file');
  const raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  const scope = [values.organisation, values.collector, values.snapshot, values.manifest];
  const bundle = values.retirement === undefined ? null : readRuntimeRetirementBundle(raw, ...scope, values.retirement);
  const receipt = values.retirement === undefined ? readRuntimeHistory(raw, ...scope) : bundle?.receipt;
  const encoded = bundle ? encodeRuntimeRetirementBundle(bundle.receipt, bundle.retirement)
    : receipt ? encodeRuntimeHistoryReceipt(receipt) : null;
  if (!receipt || receipt.projectionDigest !== values.projection
      || !encoded || !bytes.equals(encoded) || !await verifyRuntimeHistory(receipt)) {
    throw new Error('Receipt verification failed');
  }
  console.log(bundle ? 'INVENTORY_RETIREMENT_BUNDLE_MATCHED' : 'NORMALIZED_INVENTORY_RECEIPT_VERIFIED');
} catch {
  console.error('NORMALIZED_INVENTORY_RECEIPT_INVALID');
  process.exitCode = 1;
}
