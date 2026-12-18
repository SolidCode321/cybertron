import Logo from './Logo.jsx';
import { copy } from '../copy.js';

// The centred card used by every signed-out page (and the post-sign-up "check your inbox").
export default function AuthShell({ title, lead, children }) {
  return (
    <main className="auth">
      <div className="auth-glow" aria-hidden="true" />
      <div className="auth-card">
        <a href="#/" className="auth-mark" aria-label={copy.nav.homeLabel}>
          <Logo size={52} />
        </a>
        <h1 className="auth-title">{title}</h1>
        {lead && <p className="auth-lead">{lead}</p>}
        {children}
      </div>
    </main>
  );
}
