import Icon from '../icons.jsx';
import { copy } from '../copy.js';

export function ErrorMessage({ message, onRetry }) {
  if (!message) return null;
  return (
    <div className="notice notice-error" role="alert">
      <Icon name="info" />
      <p>{message}</p>
      {onRetry && (
        <button type="button" className="btn btn-quiet btn-sm" onClick={onRetry}>
          {copy.common.retry}
        </button>
      )}
    </div>
  );
}

export function SuccessMessage({ message }) {
  if (!message) return null;
  return (
    <div className="notice notice-success" role="status">
      <Icon name="check-circle" />
      <p>{message}</p>
    </div>
  );
}

/** Shown on pages where a viewer cannot change things. */
export function ReadOnlyNote() {
  return (
    <div className="callout">
      <Icon name="info" />
      <p>{copy.more.readOnlyShort}</p>
    </div>
  );
}

export function Empty({ icon = 'shield-check', title, children, action }) {
  return (
    <div className="empty">
      <span className="empty-icon">
        <Icon name={icon} size={28} />
      </span>
      {title && <h2 className="empty-title">{title}</h2>}
      {children && <p className="empty-text">{children}</p>}
      {action}
    </div>
  );
}

/** Placeholder rows while data loads (reserves space, no layout shift). */
export function Skeleton({ rows = 3, height = 72 }) {
  return (
    <div className="skeleton-list" aria-busy="true" aria-label={copy.common.loading}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton" style={{ height }} />
      ))}
    </div>
  );
}

export function PageHeader({ title, lead, children }) {
  return (
    <header className="page-header">
      <div>
        <h1>{title}</h1>
        {lead && <p className="page-lead">{lead}</p>}
      </div>
      {children && <div className="page-actions">{children}</div>}
    </header>
  );
}
