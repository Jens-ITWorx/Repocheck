'use client';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useRef,useState } from 'react';
import { ApiError } from '../../lib/api';
import { captureRequestBuilder,readNexusCapture,verifyNexusCapture,type NexusCaptureRequest,type NexusCaptureScene,type NexusCaptureSelector } from '../../lib/nexus-history';
import { useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';

export function NexusCaptureAction({sceneType,selector,disabledReason,label='Capture current canonical view'}:{sceneType:NexusCaptureScene;selector:NexusCaptureSelector;disabledReason?:string;label?:string}) {
  const {connection,sessionVersion}=useConnection();
  if(!connection)return null;
  return <CaptureAction key={`${sessionVersion}:${sceneType}:${JSON.stringify(selector)}`} sceneType={sceneType} selector={selector} disabledReason={disabledReason} label={label} />;
}
function CaptureAction({sceneType,selector,disabledReason,label}:{sceneType:NexusCaptureScene;selector:NexusCaptureSelector;disabledReason?:string;label:string}) {
  const {connection,send}=useConnection(),router=useRouter();
  const request=useRef<NexusCaptureRequest|null>(null),{pending,run}=useApiOperation();
  const [error,setError]=useState<string|null>(null);
  const allowed=connection?.actor.actor_type==='user'&&['security_analyst','administrator'].includes(connection.actor.role??'');
  async function capture() {
    if(!allowed||disabledReason||pending||!connection)return;
    request.current??=captureRequestBuilder(sceneType,selector,crypto.randomUUID());
    const payload=request.current;if(!payload){setError('This scope does not support capture.');return;}
    setError(null);
    await run(async signal=>{
      const raw=await send<unknown>('/api/v1/nexus/captures',payload,signal);
      const value=readNexusCapture(raw,connection.organisation.id);
      const returned=value&&captureRequestBuilder(value.sceneType,value.selector,payload.requestId);
      if(!value||!returned||JSON.stringify(returned)!==JSON.stringify(payload)||!await verifyNexusCapture(value))throw new ApiError('The capture acknowledgement did not match the requested scope or retained manifest.',502,'NEXUS_CAPTURE_ACK_INVALID');
      return value;
    },{onSuccess:value=>router.push(`/nexus/time?${new URLSearchParams({captureId:value.captureId,sceneType:value.sceneType,scopeDigest:value.scopeDigest})}`),onError:reason=>setError(reason.message)});
  }
  return <section className="section" aria-label="Retain this canonical scope"><div className="inline-links">{allowed&&<button type="button" className="button button--quiet" disabled={pending||Boolean(disabledReason)} onClick={capture}>{pending?'Capturing…':label}</button>}<Link href="/nexus/time">Open Time Machine</Link></div>
    {allowed&&<p className="muted">Creates a new bounded server projection for this scope at capture time. Local search, entity selection and browser paging are not retained. Retrying after an interrupted response reuses the same request identity.</p>}{disabledReason&&<p role="status">{disabledReason}</p>}{error&&<p role="alert">{error}</p>}
  </section>;
}
