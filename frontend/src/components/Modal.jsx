import { useEffect, useId, useRef } from 'react';
import Icon from '../icons.jsx';
import { copy } from '../copy.js';

// Accessible dialog on the native <dialog> element: showModal() makes the rest of the page
// inert (focus trap) and Esc fires `cancel`. Focus returns to the opener on close.
export default function Modal({ title, icon, tone = 'brand', onClose, children, footer, size = 'md' }) {
  const ref = useRef(null);
  const titleId = useId();

  useEffect(() => {
    const dlg = ref.current;
    const opener = document.activeElement;
    if (dlg && !dlg.open) dlg.showModal();
    // Prefer an element marked data-autofocus, else the dialog's first control.
    const target = dlg?.querySelector('[data-autofocus]');
    if (target) target.focus();
    return () => {
      if (dlg?.open) dlg.close();
      if (opener && typeof opener.focus === 'function' && document.contains(opener)) opener.focus();
    };
  }, []);

  return (
    <dialog
      ref={ref}
      className={`modal modal-${size}`}
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onMouseDown={(e) => {
        if (e.target === ref.current) onClose(); // backdrop click
      }}
    >
      <div className="modal-head">
        {icon && (
          <span className={`modal-icon tone-${tone}`}>
            <Icon name={icon} size={22} />
          </span>
        )}
        <h2 id={titleId}>{title}</h2>
        <button type="button" className="icon-btn modal-x" onClick={onClose} aria-label={copy.common.close}>
          <Icon name="x" />
        </button>
      </div>
      <div className="modal-body">{children}</div>
      {footer && <div className="modal-footer">{footer}</div>}
    </dialog>
  );
}
