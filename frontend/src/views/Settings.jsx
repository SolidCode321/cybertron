import { PageHeader } from '../components/Status.jsx';
import Profile from './settings/Profile.jsx';
import Security from './settings/Security.jsx';
import Notifications from './settings/Notifications.jsx';
import Household from './settings/Household.jsx';
import Plan from './settings/Plan.jsx';
import Privacy from './settings/Privacy.jsx';
import ActivityLog from './settings/ActivityLog.jsx';
import { copy } from '../copy.js';

const S = copy.settings;
const TABS = { profile: Profile, security: Security, notifications: Notifications, household: Household, plan: Plan, privacy: Privacy, 'activity-log': ActivityLog };

export function settingsTab() {
  const t = window.location.hash.replace(/^#\/?/, '').split('?')[0].split('/')[1];
  return TABS[t] ? t : 'profile';
}

export default function Settings() {
  const tab = settingsTab();
  const Tab = TABS[tab];
  return (
    <section className="page page-settings">
      <PageHeader title={S.title} />
      <nav aria-label={S.tabsLabel} className="settings-tabs">
        <ul>
          {Object.keys(TABS).map((k) => (
            <li key={k}>
              <a
                href={`#/settings/${k}`}
                aria-current={k === tab ? 'page' : undefined}
                // phones: the tab row scrolls sideways, so keep the current tab in view
                ref={k === tab ? (el) => el?.scrollIntoView({ block: 'nearest', inline: 'nearest' }) : undefined}
              >
                {S.tabs[k]}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <div className="settings-body" key={tab}>
        <Tab />
      </div>
    </section>
  );
}
