// The CyberTron mark: a soft shield with a check, on a rounded tile.
export default function Logo({ size = 32 }) {
  return (
    <svg className="logo" width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" focusable="false">
      <rect width="32" height="32" rx="9" fill="var(--brand)" />
      <path
        d="M16 6.5 9 9.3v5.2c0 4.3 3 7.9 7 8.9 4-1 7-4.6 7-8.9V9.3L16 6.5Z"
        fill="none"
        stroke="var(--on-brand)"
        strokeWidth="1.9"
        strokeLinejoin="round"
      />
      <path d="m12.9 14.9 2.2 2.2 4-4.2" fill="none" stroke="var(--on-brand)" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
