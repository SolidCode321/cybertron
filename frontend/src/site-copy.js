// All words of the public site (landing, pricing, docs, security, terms, privacy, status).
// Content blocks: a string = paragraph; {h} = sub-heading; {ul:[...]} = list; {code} = code box.

export const REPO = 'https://github.com/SolidCode321/cybertron';

export const site = {
  brand: 'CyberTron',
  nav: {
    label: 'Main',
    product: 'Product',
    pricing: 'Pricing',
    docs: 'Docs',
    security: 'Security',
    signIn: 'Sign in',
    start: 'Get started',
    menu: 'Menu',
    close: 'Close menu',
    skip: 'Skip to content',
    help: 'Help',
  },
  footer: {
    label: 'Footer',
    legal: 'Terms',
    privacy: 'Privacy',
    status: 'Status',
    security: 'Security',
    github: 'GitHub',
    note: 'Academic project — ECE Paris. Not a commercial product yet.',
  },

  home: {
    title: 'CyberTron — a calm warning when something looks wrong at home',
    h1: 'Know if something is wrong on your home network.',
    lead: 'CyberTron watches how the computers at home talk to the internet. If something looks off, it tells you in plain words and gives you one next step.',
    note: 'It watches and warns. It never changes your traffic.',
    ctaPrimary: 'Create a free account',
    ctaSecondary: 'See how it works',
    previewLabel: 'Example',
    previewTitle: 'What a warning looks like',
    previewCaption: 'Sample data, not a real home.',
    sample: {
      status: 'Something needs a look',
      statusText: 'One warning is open.',
      headline: 'A computer tried to sign in to another device many times in a row',
      device: 'Living-room PC',
      severity: 'Worth a look',
      when: '4 minutes ago',
      repeats: 'Seen 214 times · last 4 minutes ago',
      step: 'Change the password on the device it was trying to reach, then mark this as handled.',
      stepLabel: 'Your next step',
      alwaysWarn: 'Always warn me',
      fine: 'This is fine',
    },
    how: {
      h2: 'How it works',
      lead: 'Four steps. You only do the first one.',
      steps: [
        {
          icon: 'laptop',
          title: 'A small program runs on your computers',
          text: 'On Mac and Windows it is an app you open to see your warnings. Protection keeps running in the background.',
        },
        {
          icon: 'list',
          title: 'It sends summaries, never content',
          text: 'Which sites and addresses, which programs, when, and how much. Not your pages, messages, passwords or the contents of files.',
        },
        {
          icon: 'shield',
          title: 'Three layers of checking',
          text: 'Fixed rules, an AI model trained on real attacks, and what is normal for each of your devices.',
        },
        {
          icon: 'bell',
          title: 'A calm warning with one next step',
          text: 'In the dashboard, and by email if you want. Never a wall of technical terms.',
        },
      ],
    },
    layers: {
      h2: 'Three layers, so one miss is not the end',
      items: [
        { title: 'Rules', text: 'Catch known bad behaviour: port scans, password guessing, regular check-ins to the same outside address, sweeps across your network, large uploads.' },
        { title: 'AI model', text: 'Trained on a public set of labelled attacks. It judges the cases the rules cannot settle.' },
        { title: 'Your normal', text: 'Each device learns its own everyday traffic over about a day. New behaviour stands out.' },
      ],
      adaptive: 'You stay in charge. Choose “Always warn me” or “This is fine” and CyberTron turns your choice into a rule.',
    },
    watches: {
      h2: 'What it watches for',
      items: [
        'Someone scanning your devices for open doors',
        'Repeated password guessing',
        'A device checking in with an unknown address on a schedule',
        'One device probing the others at home',
        'Unusually large uploads',
        'New behaviour that is not normal for that device',
      ],
    },
    privacy: {
      h2: 'Your privacy comes first',
      lead: 'CyberTron reads connection summaries, called flow metadata, and the list of programs that run. It does not read what is inside your traffic, so it works even when everything is encrypted.',
      points: [
        'No page contents, messages, passwords or file contents',
        'You only ever see your own household',
        'Export or delete your data at any time',
      ],
      link: 'Read how we protect your data',
    },
    results: {
      h2: 'Measured, not promised',
      lead: 'Results from our own tests. They come from one lab and one live home-like setup, so treat them as early evidence.',
      items: [
        { value: '0.23%', label: 'Everyday traffic wrongly flagged by the per-device “your normal” layer in our live test.' },
        { value: '0%', label: 'Everyday traffic wrongly flagged by the AI model on that same live traffic.' },
      ],
      foot: 'Details are in the project report. We have no customers yet, so there are no testimonials here.',
    },
    devices: {
      h2: 'Works on',
      text: 'Mac (macOS 12 or newer), Windows 10 and 11, and Linux (Ubuntu and Debian).',
    },
    final: {
      h2: 'Start with one computer',
      text: 'The Free plan covers two devices and a week of history.',
      cta: 'Create a free account',
      signIn: 'I already have an account',
    },
  },

  pricing: {
    title: 'Pricing — CyberTron',
    h1: 'Pricing',
    lead: 'Pick the number of devices and how long you want history.',
    preview: 'Paid plans are not on sale yet. This is a preview of the plans, and nothing here is charged.',
    perMonth: '/month',
    free: '€0',
    popular: 'Most homes',
    cta: 'Get started',
    rows: {
      devices: 'Devices',
      history: 'History',
      members: 'Extra people',
      webhooks: 'Webhook alerts',
    },
    yes: 'Included',
    no: 'Not included',
    days: (n) => `${n} days`,
    loadFailed: 'Showing the plans as last published.',
    faqH: 'Questions',
    faq: [
      ['Can I really use it for free?', 'Yes. Free covers two devices and seven days of history, with no card needed.'],
      ['Is anything charged today?', 'No. Payments are not set up. The Home and Family plans are a preview.'],
      ['What happens if I go over my device limit?', 'Your existing devices keep working. You just cannot add new ones until you free a slot or change plan.'],
      ['What are extra people?', 'People you invite to your household, for example a partner who should see the warnings too.'],
      ['What is a webhook?', 'A way to send each new warning to another app you use. See the docs for the format.'],
      ['Does CyberTron stop attacks for me?', 'No. It detects and warns, and tells you what to do. It does not step in by itself.'],
    ],
  },

  status: {
    title: 'Status — CyberTron',
    h1: 'Status',
    lead: 'The state of the CyberTron service. This page updates every 30 seconds.',
    states: {
      ok: ['All systems working', 'Everything is running normally.'],
      degraded: ['Some parts are slow', 'CyberTron still works, but something is running below its best. We are on it.'],
      down: ['CyberTron is having a problem', 'Warnings may be late or missing. Your devices keep trying and catch up when it is back.'],
      unreachable: ['We could not check', 'This page could not reach the service. The problem may be on your side, or the service may be down. We will try again.'],
      loading: ['Checking…', ''],
    },
    component: { ok: 'Working', degraded: 'Slow', down: 'Not working', unknown: 'Unknown' },
    names: {
      api: 'Dashboard and sign-in',
      database: 'Data storage',
      queue: 'Incoming connection summaries',
      worker: 'Checking and warnings',
      detection_model: 'AI model',
    },
    model: 'Model version',
    checked: 'Last checked',
    retry: 'Check now',
  },

  docs: {
    title: 'Help — CyberTron',
    h1: 'Help centre',
    lead: 'Everything you need to set up CyberTron and understand what it tells you.',
    toc: 'On this page',
    sections: [
      {
        id: 'start',
        title: 'Getting started',
        body: [
          'You need an account and a Mac, a Windows 10 or 11 PC, or a Linux computer (Ubuntu or Debian). It takes a few minutes.',
          { h: '1. Create your account' },
          'Choose Get started, enter your email and a password of at least 10 characters. Check your inbox and confirm your email address.',
          { h: '2. Add a device' },
          'Mac and Windows: open Devices, choose Add a device and download the app. Install it, sign in, and choose Protect this computer. Your computer asks for permission once.',
          'Linux: open Devices, choose Add a device, paste your personal command into the Terminal (on Ubuntu press Ctrl + Alt + T) and press Enter. It may ask for the computer’s password. That is normal.',
          { code: 'curl -fsSL https://<your-console>/install.sh | sudo bash -s -- --console https://<your-console> --token <your-one-time-token>' },
          'The command above is an example. The dashboard shows yours, already filled in. It works once and expires after a short time.',
          'The device appears on your Devices page by itself within a minute or two.',
          { h: 'What the first day of learning means' },
          'Each device learns what is normal for it. During this time the device shows a progress bar. Until it finishes, CyberTron compares the device with typical home traffic, so a few extra warnings are possible. After about a day it uses the device’s own normal, which is refreshed every day.',
        ],
      },
      {
        id: 'warnings',
        title: 'Understanding warnings',
        body: [
          'Each warning has a short headline, a device, a priority and one recommended step. Open it to see what happened and why CyberTron noticed.',
          { ul: ['Important: act soon, using the recommended step.', 'Worth a look: it can be harmless, but check.', 'Low priority: unusual, usually nothing.'] },
          'When the same activity keeps happening, CyberTron groups it into one warning and counts it, for example “Seen 214 times”.',
          'A warning is closed only when you confirm its recommended step or mark it fine. The home status never says everything is fine while a serious warning is open or still arriving.',
          'Technical details are available on request under each warning.',
        ],
      },
      {
        id: 'rules',
        title: 'Your rules',
        body: [
          'You can teach CyberTron. On a warning, choose one of two answers.',
          { ul: ['Always warn me: keep warning about this, every time.', 'This is fine: stop warning me about this computer address or website.'] },
          '“This is fine” covers one computer address or one website, never a whole port or service, because that would be too broad. You can see and undo all your choices on the Your rules page.',
        ],
      },
      {
        id: 'household',
        title: 'Household and roles',
        body: [
          'A household is one set of devices and warnings, owned by one account. You can invite family by email.',
          { ul: ['Owner: everything, including the plan and deleting the household.', 'Admin: add and remove devices, change rules, handle warnings.', 'Viewer: look, but not change anything.'] },
          'An invitation link works once and expires after 7 days. Each person can belong to one other household at a time. Anyone can leave a household they joined.',
        ],
      },
      {
        id: 'notifications',
        title: 'Notifications and webhooks',
        body: [
          'CyberTron emails verified people in your household about important warnings, at most one email every 10 minutes per household. You can also get a daily or weekly summary, including quiet weeks. Choose what you receive under Settings.',
          { h: 'Webhooks (Family plan)' },
          'A webhook sends each new warning to a web address you choose, so other tools can react. The address must be https and public.',
          { code: '{\n  "event": "alert.created",\n  "alert": {\n    "id": "…", "created_at": "…",\n    "severity": "high", "kind": "…",\n    "headline": "…", "device": "…"\n  },\n  "url": "https://…"\n}' },
          'Every request has a header with a signature, so you know it came from CyberTron: X-CyberTron-Signature: sha256=<hex>. It is an HMAC-SHA256 of the raw request body, using your webhook secret. The secret is shown once, when you create the webhook.',
          { code: 'import hmac, hashlib\n\ndef is_valid(secret: bytes, body: bytes, header: str) -> bool:\n    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()\n    return hmac.compare_digest(expected, header)' },
          'Check the signature on the raw bytes before you parse the JSON. Requests time out after 5 seconds and are not redirected.',
        ],
      },
      {
        id: 'privacy',
        title: 'Privacy and your data',
        body: [
          'CyberTron sees connection summaries (which site or address, when, how much) and which programs run, not the content. See Privacy for details.',
          'Under Settings, Privacy you can download everything we hold about you as a JSON file, and delete your account. Deleting an owner account deletes the whole household’s data. Other members go back to their own empty household.',
          'To delete the data of one computer only, remove it under Devices, then open Removed devices and choose Delete its data.',
        ],
      },
      {
        id: 'troubleshooting',
        title: 'Troubleshooting',
        body: [
          { h: 'My device says it is not checking in' },
          { ul: ['Check that the computer is on and connected to the internet.', 'Agents check in about once a minute. Wait a few minutes after turning it on.', 'Check the service on the Status page.', 'On Linux, run: sudo systemctl status cybertron-agent'] },
          { h: 'The device is not in my list after installing' },
          'The command works once and expires. Generate a new one from Add a device and run it again.',
          { h: 'I hit my device limit' },
          'Remove a device you no longer use, or see the plans on the Pricing page.',
          { h: 'Uninstall' },
          'Mac: open the app and choose Uninstall CyberTron in the CyberTron menu. Dragging the app to the Trash removes the window but not the protection.',
          'Windows: open Settings, Apps, Installed apps, and uninstall CyberTron.',
          'Linux, or if you used a command: run the command below. On Windows, run the install command again with -Uninstall at the end.',
          { code: 'curl -fsSL https://<your-console>/install.sh | sudo bash -s -- --uninstall' },
          'Uninstalling also takes the device off your dashboard. If you are stuck, open an issue on GitHub.',
        ],
      },
    ],
  },

  security: {
    title: 'Security — CyberTron',
    h1: 'How we protect your account and data',
    lead: 'Plain words, and honest about what is not perfect.',
    draft: null,
    sections: [
      {
        id: 'accounts',
        title: 'Your account',
        body: [
          { ul: [
            'Passwords are stored as Argon2 hashes, never in readable form. Weak and very common passwords are refused.',
            'You stay signed in through a protected cookie that scripts on a page cannot read (httpOnly). Every change you make also carries a CSRF check.',
            'Two-factor sign-in (an authenticator app) is available, with single-use recovery codes.',
            'Sign out everywhere ends every session on every device.',
            'Sign-in, sign-up and password-reset attempts are rate limited.',
          ] },
        ],
      },
      {
        id: 'data',
        title: 'Your data',
        body: [
          { ul: [
            'Only connection summaries, program names and changes to system files are collected, never the content of your traffic or files.',
            'Passwords and keys typed into program commands are blanked out on your computer, before anything is sent. This catches the usual forms, not every possible one.',
            'Every record belongs to one household. You cannot see another household’s data, and the server checks this on every request.',
            'Each device has its own key, which you can revoke by removing the device.',
            'Everything travels over HTTPS.',
            'Connection records are kept for up to 30 days and warnings for up to a year, or less on shorter plans.',
            'There are daily backups. The Privacy notice says where the data is hosted.',
          ] },
        ],
      },
      {
        id: 'testing',
        title: 'How we tested it',
        body: [
          'We ran three rounds of red and blue team testing on a local copy of the system: one side attacks, the other fixes and proves the fix with a test. Result: 14 findings, 1 High, no Critical or Medium, and all fixed or mitigated except two accepted ones. The last two rounds found nothing High or Critical.',
          'Known limits we accept for now:',
          { ul: [
            'Look-alike letters in device names can still be confusing.',
            'The AI model files are checked by a hash before loading, but whoever controls the server could still replace them.',
            'While our short-lived cache is down, some protections such as rate limits pause. Sign out everywhere still works.',
          ] },
          'This was a student project test, not an independent audit, and we hold no security certification. Report a problem through GitHub and we will answer.',
        ],
      },
    ],
  },
};

export const FALLBACK_PLANS = [
  { key: 'free', name: 'Free', price: 0, devices: 2, history_days: 7, members: 0, webhooks: false },
  { key: 'home', name: 'Home', price: 4, devices: 5, history_days: 90, members: 2, webhooks: false },
  { key: 'family', name: 'Family', price: 9, devices: 15, history_days: 365, members: 5, webhooks: true },
];

// The two legal pages need facts only the operator knows (GET /privacy-info, set in deploy/.env).
const MISSING = '[not filled in yet by whoever runs this service]';
const who = (i) => i.controller || MISSING;
const mail = (i) => i.email || MISSING;

export const termsPage = (info) => ({
    title: 'Terms of service — CyberTron',
    h1: 'Terms of service',
    draft: 'Draft. These terms have not been reviewed by a lawyer. CyberTron is an academic project (ECE Paris, MSc Cybersecurity Management).',
    updated: 'Last updated: 24 December 2026',
    sections: [
      { id: 'who', title: '1. Who we are', body: ['CyberTron is run as an academic project by a student group at ECE Paris. Provider and data controller: ' + who(info) + '.'] },
      { id: 'service', title: '2. What the service does', body: ['CyberTron checks connection summaries from devices you add and warns you about activity that looks wrong. It detects and warns. It does not interfere with your traffic and it cannot promise to find every attack. Do not rely on it as your only protection.'] },
      { id: 'account', title: '3. Your account', body: ['You must give a real email address, keep your password private and tell us if you think someone else used your account. You are responsible for what happens under your account and for the people you invite.'] },
      { id: 'use', title: '4. Using it properly', body: ['Only add devices and networks you own or are allowed to monitor. Do not attack the service, test it without permission, or use it to spy on others.'] },
      { id: 'plans', title: '5. Plans and payment', body: ['At this stage the service is offered as a preview. No payment is taken, and plan limits are shown on the Pricing page. If paid plans start, we will tell you first and you will not be charged without your agreement.'] },
      { id: 'avail', title: '6. Availability and changes', body: ['The service is provided as is, with no guaranteed uptime. We may change or stop it, and we will try to warn you in advance. You can export your data at any time.'] },
      { id: 'liability', title: '7. Liability', body: ['As far as the law allows, we are not liable for losses from missed or wrong warnings, or from downtime. Nothing here limits rights you have by law that cannot be limited.'] },
      { id: 'end', title: '8. Ending', body: ['You can delete your account at any time. We may suspend accounts that break these terms.'] },
      { id: 'law', title: '9. Law and contact', body: ['The law of the country where the provider is established applies. If you are a consumer in the EU, you keep the protection of your own country’s law and courts. Contact: ' + mail(info) + '.'] },
    ],
  });

export const privacyPage = (info) => ({
  title: 'Privacy — CyberTron',
  h1: 'Privacy notice',
  draft: 'Draft. This notice has not been reviewed by a lawyer. CyberTron is an academic project (ECE Paris, MSc Cybersecurity Management).',
  updated: 'Last updated: 24 December 2026',
  sections: [
    { id: 'controller', title: 'Who is responsible', body: [`Data controller: ${who(info)}. Contact for privacy questions: ${mail(info)}.`] },
    { id: 'collect', title: 'What we collect', body: [
      { h: 'About you' },
      { ul: [
        'Account: email address, a hashed password, optional display name, plan and sign-in security settings.' + (info.google ? ' If you use Sign in with Google: your Google account number and email address.' : ''),
        'Your household: who is in it and their roles, your rules and choices.',
        'Activity log: sign-ins and changes to the account, with the time and IP address.',
      ] },
      { h: 'From each computer you protect' },
      { ul: [
        'The computer: its name, system version, network addresses and when it last checked in.',
        'Connections: the addresses and names of the websites and services it contacts, ports, times, amounts of data, and the program that made the connection. This can show which websites were visited. It never includes pages, messages or searches.',
        'Programs: the name, location, command line and user name of programs that run, the files and connections they have open, and when they started. Passwords and keys in command lines are blanked out on the computer in the usual forms.',
        'Files: when startup items, system programs, password stores or programs in temporary folders change, the file’s location, size and time, and a fingerprint of system programs. Never what is inside a file.',
        'What we work out from this: warnings, incidents and a picture of what is normal for that computer.',
      ] },
      'You need to give us an email address and this device data for the service to work. Your display name is optional.',
      'We use no advertising or tracking. The only cookies are for signing in. Your theme and a few display choices stay in your browser.',
    ] },
    { id: 'others', title: 'If someone else added your computer', body: [
      'Whoever adds a computer can see the information above for everyone who uses it, and so can the people they invite to their household. They must be allowed to monitor it and must tell you. You have the same rights as they do: contact us, or ask them to remove the computer.',
    ] },
    { id: 'why', title: 'Why, and on what legal basis', body: [
      { ul: [
        'To protect your computers, show you warnings and email you about serious ones: because you asked for this service (contract, Article 6(1)(b)).',
        'To keep the service itself secure, with sign-in logs and rate limits, and to protect other people who use a computer you added: our legitimate interest in security (Article 6(1)(f)).',
        'To send the daily or weekly summary: our legitimate interest in keeping you informed. You can turn it off at any time under Settings, Notifications.',
      ] },
      'We do not sell your data, use it for advertising, or use it to train models for others. The model of what is normal for a computer is used only for that computer.',
      'Software decides which activity looks suspicious. It can be wrong, it has no legal effect on you, and nothing on your computer is blocked or stopped unless a person in your household chooses it.',
    ] },
    { id: 'keep', title: 'How long we keep it', body: [
      { ul: [
        'Connections and programs: 30 days at most, or fewer on plans with shorter history.',
        'Warnings and incidents: up to 365 days, or fewer on shorter plans.',
        'Activity log: 365 days.',
        'A removed computer: up to 365 days, or until you choose Delete its data.',
        'Used or expired codes and invitations, and data that could not be processed: 7 days.',
        'Account: until you delete it.',
        'Backups: the newest 14 daily backups, so deleted data can remain in backups for about two weeks.',
      ] },
    ] },
    { id: 'processors', title: 'Who else handles it', body: [
      { ul: [
        `Hosting: ${info.region || MISSING}.`,
        `Email delivery: ${info.email_provider || MISSING}.`,
        ...(info.google ? ['Google, only if you choose Sign in with Google.'] : []),
        'Domain name servers: to show a name instead of a number, the service looks up addresses your computers contacted. The question contains that address, not who you are.',
        'A webhook address, only if you set one.',
      ] },
      'If your data is stored outside the European Economic Area in a country the European Commission has not recognised as adequate, we rely on the Commission’s standard contractual clauses with the provider. Contact us for a copy.',
      'We download lists of known dangerous addresses and compare them on our own server. Your data is not sent to the list makers.',
    ] },
    { id: 'rights', title: 'Your rights', body: [
      'You can access your data, correct it, delete it, take it with you, and ask us to restrict its use. You can object to anything we do on the basis of legitimate interest. We answer within one month.',
      { ul: [
        'Access and take with you: Settings, Your data, Download my data.',
        'Correct: change your name and email under Settings, and a computer’s name under Devices.',
        'Delete everything: Settings, Your data, Delete my account. If you own the household, this deletes the whole household’s data.',
        'Delete one computer’s data: remove it under Devices, then Removed devices, Delete its data.',
        'Stop collection: remove the computer under Devices or uninstall the app. It takes effect straight away.',
        `Anything else: ${mail(info)}.`,
      ] },
      'You can also complain to your data protection authority. In France this is the CNIL (cnil.fr).',
    ] },
    { id: 'security', title: 'Security', body: ['See the Security page for how we protect your data. If a breach is likely to put you at high risk, we will tell you without undue delay.'] },
    { id: 'changes', title: 'Changes', body: ['If we change this notice in a meaningful way, we will email you or say so in the dashboard before the change applies.'] },
  ],
});
