import { useEffect, useState } from 'react';
import './site.css';
import Layout from './Layout.jsx';
import Landing from './Landing.jsx';
import Pricing from './Pricing.jsx';
import StatusPage from './StatusPage.jsx';
import Doc from './Doc.jsx';
import { api } from '../api.js';
import { privacyPage, site, termsPage } from '../site-copy.js';

/** A legal page once the operator's details are known (or could not be loaded). */
function Legal({ make }) {
  const [page, setPage] = useState(null);
  useEffect(() => {
    api.privacyInfo().catch(() => ({})).then((info) => setPage(make(info || {})));
  }, [make]);
  return page && <Doc page={page} toc="On this page" />;
}

const PAGES = {
  '': Landing,
  pricing: Pricing,
  status: StatusPage,
  docs: () => <Doc page={site.docs} toc={site.docs.toc} />,
  security: () => <Doc page={site.security} />,
  terms: () => <Legal make={termsPage} />,
  privacy: () => <Legal make={privacyPage} />,
};

/** Route key for a public page, or null (login, register, dashboard routes, unknown). */
export function publicRoute() {
  const k = window.location.hash.replace(/^#\/?/, '').split(/[/?]/)[0];
  return k in PAGES ? k : null;
}

export function usePublicRoute() {
  const [r, setR] = useState(publicRoute);
  useEffect(() => {
    const on = () => { setR(publicRoute()); window.scrollTo(0, 0); };
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  return r;
}

export default function Site({ route, authed }) {
  const Page = PAGES[route];
  return (
    <Layout route={route} authed={authed}>
      <Page />
    </Layout>
  );
}
