'use client';

import { useApiQuery, useConnection } from './connection-provider';
import { validateDemoMetadata } from '../lib/demo';
import { readDemoStoryIndex } from '../lib/demo-stories';

const DEMO_METADATA_PATH = '/api/v1/demo/metadata';

export function DemoRuntimeCard() {
  const { connection } = useConnection();
  const organisation = connection?.organisation.mode === 'demo'
    ? connection.organisation
    : null;
  const { data, loading, error, reload } = useApiQuery<unknown>(
    organisation ? DEMO_METADATA_PATH : null,
  );
  const canReadStories = connection?.actor.actor_type === 'user'
    && ['project_owner', 'security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  const stories = useApiQuery<unknown>(organisation && canReadStories ? '/api/v1/demo/stories' : null);
  const storyIndex = organisation && stories.data !== null ? readDemoStoryIndex(stories.data, organisation.id) : null;

  if (!organisation || error?.status === 404 || storyIndex?.schemaVersion === 'demo-story-index-v2' || storyIndex?.schemaVersion === 'demo-story-index-v3' || storyIndex?.schemaVersion === 'demo-story-index-v4') return null;

  const metadata = data === null
    ? null
    : validateDemoMetadata(data, organisation.id);
  const invalidPayload = !loading && !error && metadata === null;

  return (
    <section className="section" aria-labelledby="demo-runtime-title">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Synthetic demo data</p>
          <h2 id="demo-runtime-title">Synthetic runtime placeholders</h2>
          <p>
            Fictional examples only. These placeholders are unobserved and read-only;
            they do not describe live runtime infrastructure.
          </p>
        </div>
      </div>

      {loading ? (
        <p className="async-state async-state--loading" role="status" aria-live="polite">
          <span className="async-state__pulse" aria-hidden="true" />
          Loading synthetic runtime placeholders…
        </p>
      ) : error || invalidPayload ? (
        <div className="async-state async-state--error" role="alert">
          <div className="async-state__copy">
            <p className="eyebrow">Runtime placeholders unavailable</p>
            <p>
              {invalidPayload
                ? 'The demo metadata did not match this organisation, so its contents are hidden.'
                : 'The synthetic runtime examples could not be loaded. Try again.'}
            </p>
          </div>
          <button className="button button--quiet" type="button" onClick={reload}>
            Retry
          </button>
        </div>
      ) : metadata?.runtimePlaceholders.length ? (
        <ul className="runtime-hosts" aria-label="Fictional runtime host examples">
          {metadata.runtimePlaceholders.map((placeholder, hostIndex) => (
            <li key={`${placeholder.host}-${hostIndex}`} className="runtime-host">
              <h3>Host placeholder: {placeholder.host}</h3>
              <p className="muted">Unobserved · synthetic · read-only</p>
              <p>Fictional workload examples</p>
              {placeholder.workloads.length > 0 ? (
                <ul className="runtime-workloads">
                  {placeholder.workloads.map((workload, workloadIndex) => (
                    <li key={`${workload}-${workloadIndex}`}>{workload}</li>
                  ))}
                </ul>
              ) : (
                <p className="muted">No workload examples are defined for this placeholder.</p>
              )}
            </li>
          ))}
        </ul>
      ) : metadata ? (
        <p className="empty-state" role="status">
          No synthetic runtime placeholders are defined for this organisation.
        </p>
      ) : null}
    </section>
  );
}
