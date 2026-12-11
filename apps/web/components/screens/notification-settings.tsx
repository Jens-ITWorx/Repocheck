'use client';

import Link from 'next/link';
import { useState } from 'react';
import { ApiError } from '../../lib/api';
import { KIND_TEXT, NOTIFICATION_TEST_PATH, deliveryText, notificationTestBody, notificationsPath, readNotificationPage, readNotificationTest } from '../../lib/notifications';
import { formatTimestamp } from '../../lib/view-models';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { AsyncState, Pagination, StateBadge } from '../ui';

type Notice = { tone: 'ok' | 'error'; text: string } | null;

function invalid() {
  return new ApiError('The notification response could not be verified.', 502, 'INVALID_NOTIFICATION_RESPONSE');
}

/** Channel status, recent deliveries and a test send. The channel URL and token never reach the browser. */
export function NotificationSettings({ organisationId }: { organisationId: string | undefined }) {
  const { send } = useConnection();
  const [cursor, setCursor] = useState<string | null>(null);
  const query = useApiQuery<unknown>(organisationId ? notificationsPath(cursor) : null);
  const page = query.data === null ? null : readNotificationPage(query.data, organisationId);
  const [notice, setNotice] = useState<Notice>(null);
  const { pending, run } = useApiOperation();

  function sendTest() {
    if (pending || !page?.configured) return;
    setNotice(null);
    void run(async signal => {
      const result = readNotificationTest(await send<unknown>(NOTIFICATION_TEST_PATH, notificationTestBody(), signal), organisationId);
      if (!result) throw invalid();
      return result;
    }, {
      onSuccess: result => setNotice({ tone: 'ok', text: result.created
        ? 'Test notification queued. The worker sends it on its next pass.'
        : 'A test notification was already queued this minute.' }),
      onError: error => setNotice({ tone: 'error', text: error.message }),
      onSettled: () => { setCursor(null); query.reload(); },
    });
  }

  return (
    <>
      {notice ? <p className={`settings-notice settings-notice--${notice.tone}`} role={notice.tone === 'error' ? 'alert' : 'status'}>{notice.text}</p> : null}
      <section className="settings-card panel">
        <div className="settings-card__heading">
          <div>
            <h2>Channel</h2>
            <p className="muted">The operator sets one webhook or ntfy channel with REPOCHECK_NOTIFY_URL. Its address and token are never shown here.</p>
          </div>
          <button type="button" className="button button--primary" disabled={pending || query.loading || !page?.configured} onClick={sendTest}>
            {pending ? 'Queuing…' : 'Send test notification'}
          </button>
        </div>
        <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !page ? invalid() : null)} onRetry={query.reload} />
        {page ? (
          <div className="settings-facts">
            <div><span>Channel</span><strong>{page.configured ? 'Configured' : 'Not configured'}</strong></div>
            <div><span>On this page</span><strong>{page.items.filter(item => item.status === 'delivered').length} sent · {page.items.filter(item => item.status === 'queued').length} queued · {page.items.filter(item => item.status === 'failed').length} failed</strong></div>
          </div>
        ) : null}
        {page && !page.configured ? <p className="muted">Nothing is queued or sent until the operator configures a channel and restarts the API and worker.</p> : null}
      </section>
      <section className="settings-card panel">
        <div className="settings-card__heading">
          <div>
            <h2>Recent deliveries</h2>
            <p className="muted">Overdue work, assignments, exception reviews and expiry, failed scans and failed Gitea statuses, newest first.</p>
          </div>
        </div>
        {page ? (page.items.length === 0 ? <p className="muted">No notifications yet.</p> : (
          <div className="table-wrap" role="region" aria-label="Recent notifications" tabIndex={0}>
            <table className="data-table">
              <thead><tr><th scope="col">Created</th><th scope="col">Kind</th><th scope="col">Message</th><th scope="col">Delivery</th></tr></thead>
              <tbody>{page.items.map(item => (
                <tr key={item.notificationId}>
                  <td>{formatTimestamp(item.createdAt)}</td>
                  <td>{KIND_TEXT[item.kind]}</td>
                  <td><strong>{item.title}</strong><br />{item.targetPath ? <Link href={item.targetPath}>{item.body}</Link> : item.body}</td>
                  <td><StateBadge state={item.status} /> <span className="muted">{deliveryText(item)}</span></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )) : null}
        <Pagination nextCursor={page?.nextCursor ?? null} loading={query.loading}
          onNext={() => { if (page?.nextCursor) setCursor(page.nextCursor); }}
          onReset={cursor ? () => setCursor(null) : undefined} />
      </section>
    </>
  );
}
