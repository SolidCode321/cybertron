import Logo from './Logo.jsx';

// The centred card used by every signed-out page (and the post-sign-up "check your inbox").
export default function AuthShell({ title, lead, children }) {
  return (
    <main className="auth">
      <div className="auth-glow" aria-hidden="true" />
      <div className="auth-card">
        <div className="auth-mark">
          <Logo size={52} />
        </div>
        <h1 className="auth-title">{title}</h1>
        {lead && <p className="auth-lead">{lead}</p>}
        {children}
      </div>
    </main>
  );
}
