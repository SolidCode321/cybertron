import { useState } from 'react';
import { api } from '../../api.js';
import DeleteAccountDialog from '../../components/DeleteAccountDialog.jsx';
import { ErrorMessage } from '../../components/Status.jsx';
import Icon from '../../icons.jsx';
import { download, useAction } from './useAction.js';
import { copy } from '../../copy.js';

const P = copy.settings.privacy;

export default function Privacy() {
  const [deleting, setDeleting] = useState(false);
  const [st, run] = useAction();
  return (
    <>
      <section className="card settings-card stack" aria-labelledby="exp-h">
        <h2 id="exp-h">{P.exportTitle}</h2>
        <p className="muted">{P.exportLead}</p>
        <ErrorMessage message={st.error} />
        <div className="row">
          <button
            type="button"
            className="btn btn-secondary"
            disabled={st.busy}
            onClick={() => run(async () => download(P.exportFile, JSON.stringify(await api.exportData(), null, 2), 'application/json'), '')}
          >
            <Icon name="download" />
            {st.busy ? copy.common.pleaseWait : P.exportButton}
          </button>
        </div>
      </section>
      <section className="card settings-card stack" aria-labelledby="notice-h">
        <h2 id="notice-h">{P.noticeTitle}</h2>
        <p className="muted">{P.noticeLead}</p>
        <a href="#/privacy">{P.noticeLink}</a>
      </section>
      <section className="card settings-card stack" aria-labelledby="del-h">
        <h2 id="del-h">{P.deleteTitle}</h2>
        <p className="muted">{P.deleteLead}</p>
        <p className="muted small">{P.google}</p>
        <div className="row">
          <button type="button" className="btn btn-danger-quiet" onClick={() => setDeleting(true)}>
            <Icon name="trash" />
            {P.deleteButton}
          </button>
        </div>
      </section>
      {deleting && <DeleteAccountDialog onClose={() => setDeleting(false)} />}
    </>
  );
}
