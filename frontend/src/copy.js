// Every user-facing string lives here (English). Templated strings are functions so a
// French copy can be added later by swapping this module. No emoji. Never say "Block"
// (Phase 1 is detection-only — see docs/CONTRACT.md "Wording contract").

export const copy = {
  brand: 'CyberTron',
  tagline: 'Keeps an eye on your family’s devices and tells you, in plain words, when something looks wrong.',

  common: {
    loading: 'Loading…',
    close: 'Close',
    cancel: 'Cancel',
    back: 'Back',
    retry: 'Try again',
    details: 'Details',
    hideDetails: 'Hide details',
    technicalDetails: 'Technical details',
    copy: 'Copy',
    copied: 'Copied',
    selectToCopy: 'Selected — press Ctrl+C (or Cmd+C) to copy',
    unknown: 'Unknown',
    never: 'never',
    on: 'On',
    off: 'Off',
    pleaseWait: 'Please wait…',
  },

  nav: {
    label: 'Main',
    skip: 'Skip to content',
    home: 'Home',
    devices: 'Devices',
    warnings: 'Warnings',
    activity: 'Activity',
    rules: 'Your rules',
    account: 'Account',
    signedInAs: 'Signed in as',
    signOut: 'Sign out',
    signOutEverywhere: 'Sign out on all devices',
    invite: 'Invite someone',
    deleteAccount: 'Delete my account',
    newWarnings: (n) => `${n} new ${n === 1 ? 'warning' : 'warnings'}`,
  },

  account: {
    inviteTitle: 'Invite someone',
    inviteLead:
      'Send this link to the person you want to invite, for example by text message or email. They can use it to create their own CyberTron account.',
    invitePreparing: 'Creating your invite link…',
    copyLink: 'Copy link',
    inviteOnce: 'The link works for one person only.',
    inviteExpires: (when) => `It expires ${when}.`,
    inviteSeparate:
      'They get their own separate account: they won’t see your devices or warnings, and you won’t see theirs.',
    done: 'Done',
    deleteTitle: 'Delete your account?',
    deleteLead: 'This permanently deletes your CyberTron account and everything in it:',
    deleteItems: [
      'all your devices — they will stop being protected straight away',
      'all warnings and recorded activity',
      'your rules and any invite links you created',
    ],
    deleteFinal: 'This can’t be undone. To protect your devices again later, you’d need a new account.',
    deleteAgents:
      'The CyberTron program stays installed on your devices, but it can no longer send anything. You can remove it from each device whenever you like.',
    passwordLabel: 'Type your password to confirm',
    wrongPassword: 'That password isn’t right. Please try again.',
    deleteConfirm: 'Delete my account',
    deleting: 'Deleting…',
  },

  errors: {
    offline: 'We can’t reach your CyberTron server right now. Check your internet connection and try again.',
    sessionExpired: 'You’ve been signed out for your security. Please sign in again.',
    generic: 'Something went wrong on our side. Please try again in a moment.',
    notFound: 'We couldn’t find that. It may have been removed already.',
    invalid: 'That doesn’t look quite right. Please check what you typed.',
    tooMany: 'Too many attempts. Please wait a few minutes and try again.',
    loadFailed: 'We couldn’t load this just now. We’ll keep trying.',
  },

  time: {
    justNow: 'just now',
    secondsAgo: () => 'a few seconds ago',
    minutesAgo: (n) => (n === 1 ? '1 minute ago' : `${n} minutes ago`),
    hoursAgo: (n) => (n === 1 ? '1 hour ago' : `${n} hours ago`),
    daysAgo: (n) => (n === 1 ? 'yesterday' : `${n} days ago`),
    inMinutes: (n) => (n <= 1 ? 'in about a minute' : `in ${n} minutes`),
    inHours: (n) => (n === 1 ? 'in about an hour' : `in ${n} hours`),
    inDays: (n) => (n === 1 ? 'tomorrow' : `in ${n} days`),
  },

  auth: {
    signInTitle: 'Welcome back',
    registerTitle: 'Create your account',
    email: 'Email address',
    password: 'Password',
    passwordHint: 'At least 10 characters. A few unrelated words make a strong, easy-to-remember password.',
    showPassword: 'Show password',
    hidePassword: 'Hide password',
    signIn: 'Sign in',
    register: 'Create account',
    toRegister: 'New here? Create an account',
    toSignIn: 'Already have an account? Sign in',
    badCredentials: 'That email and password don’t match. Please try again.',
    emailTaken: 'There’s already an account with this email. Try signing in instead.',
    registrationClosed: 'New accounts can’t be created on this server right now.',
    inviteOnly: 'CyberTron is invite-only. Ask the person who set it up for an invite link.',
    inviteCode: 'Invite code',
    inviteCodeHint: 'It’s filled in for you when you open the invite link.',
    inviteInvalid: 'That invite code doesn’t work. It may have been used already or expired. Ask for a new invite link.',
    weakPassword: 'Please choose a password with at least 10 characters.',
    passwordTooLong: 'That password is too long. Please keep it under 256 characters.',
    passwordIsEmail: 'Please don’t use your email address as your password. Choose something else.',
    passwordTooCommon: 'That password is too common and easy to guess. Please choose a different one — a few unrelated words work well.',
    privacy: 'CyberTron looks at how your devices connect, never at what you type or read.',
  },

  home: {
    title: 'Home',
    safeTitle: 'Your home network looks safe',
    attentionTitle: (n) => (n === 1 ? '1 thing needs your attention' : `${n} things need your attention`),
    dangerTitle: 'Possible attack\u00a0— please review',
    noDevicesTitle: 'Let’s protect your first device',
    noDevicesLead: 'Add a computer and CyberTron will start watching it for attacks within a minute.',
    subtitle: (devices, ago) =>
      `${devices} ${devices === 1 ? 'device' : 'devices'} protected · last checked ${ago}`,
    subtitleNever: (devices) => `${devices} ${devices === 1 ? 'device' : 'devices'} protected · waiting for the first check-in`,
    reviewWarnings: 'Review warnings',
    addDevice: 'Add a device',
    seeNumbers: 'See the numbers',
    hideNumbers: 'Hide the numbers',
    yourDevices: 'Your devices',
    allDevices: 'All devices',
    stats: {
      devices: 'Devices',
      online: 'Checking in now',
      flows: 'Connections checked today',
      open: 'Open warnings',
    },
    howTitle: 'How CyberTron protects you',
    howLead: 'Every connection your devices make goes through three layers of checks.',
    layers: [
      {
        icon: 'rules',
        title: 'Rules you and we set',
        text: 'Known bad and known good addresses, plus the choices you make on warnings. These are applied first and always win.',
      },
      {
        icon: 'sparkles',
        title: 'AI trained on millions of real attacks',
        text: 'A model that learned what scans, floods, password guessing and hijacked devices look like.',
      },
      {
        icon: 'activity',
        title: 'Watching for unusual behaviour',
        text: 'Learns what’s normal for each of your devices, then tells you when one starts doing something out of character — to catch new kinds of attacks.',
      },
    ],
    modelOn: 'AI protection is on',
    modelOff: 'AI protection is not set up yet — your rules and scan detection are still working.',
    modelUpdated: (ago) => `Last updated ${ago}`,
    detectionRate: 'Attacks caught in testing',
    falseAlarmRate: 'False alarms on normal traffic',
    newAttackRate: 'Never-seen-before attacks caught',
    detectionRateHint: (n) => `Out of every 1,000 attacks in our test set, about ${n} were caught.`,
    falseAlarmHint: (p) => `About ${p} of normal connections were wrongly flagged.`,
    metricsNote: 'Measured on the public CIC-IDS2017 research dataset.',
  },

  devices: {
    title: 'Devices',
    lead: 'The computers CyberTron is watching for you.',
    add: 'Add a device',
    addHint: 'Protect another computer',
    protected: 'Protected',
    notCheckingIn: (ago) => `Not checking in · last seen ${ago}`,
    neverCheckedIn: 'Waiting for its first check-in',
    lastSeen: (ago) => `Last check-in ${ago}`,
    removed: (ago) => `Stopped ${ago}`,
    empty: 'No devices yet. Add your first computer and CyberTron will start watching it.',
    details: {
      addresses: 'Network addresses',
      noAddresses: 'Not reported yet',
      hostname: 'Computer name',
      system: 'Operating system',
      version: 'CyberTron version',
      added: 'Added',
      key: 'Device key',
    },
    remove: 'Stop protecting this device',
    removeTitle: (name) => `Stop protecting ${name}?`,
    removeBody:
      'CyberTron will stop watching this device straight away and it will disappear from your list. To protect it again later, you’ll need to add it as a new device.',
    removeConfirm: 'Stop protecting',
    removedDevices: (n) => `Removed devices (${n})`,
    baseline: {
      learning: (pct) => `Learning what’s normal for this device · ${pct}%`,
      active: 'Knows this device’s normal behaviour',
      progressLabel: 'Learning what’s normal for this device',
      label: 'Normal behaviour',
      learningDetail: (seen, needed) =>
        `Still learning: ${seen} of ${needed} everyday connections seen so far. Until then, CyberTron compares it with typical home traffic.`,
      activeDetail: (ago) => `Learned from this device’s own everyday traffic, updated ${ago}. It is refreshed every day.`,
    },
    enroll: {
      title: 'Add a device',
      lead: 'It takes about a minute. You’ll need the computer you want to protect.',
      step1Title: 'Open the Terminal app on that device',
      step1Text: 'On Ubuntu, press Ctrl + Alt + T. On a Raspberry Pi, click the black screen icon at the top.',
      step2Title: 'Paste this command and press Enter',
      step2Text: 'It may ask for the device’s password — that’s normal.',
      step3Title: 'Wait about a minute',
      step3Text: 'The device will appear on your Devices page by itself. You can close this window.',
      worksOn: 'Works on Linux computers: Ubuntu, Debian, Raspberry Pi.',
      expires: (when) => `This command works once and expires ${when}.`,
      preparing: 'Preparing your personal install command…',
      copyCommand: 'Copy command',
      done: 'Done',
    },
  },

  severity: {
    high: 'Important',
    medium: 'Worth a look',
    low: 'Low priority',
  },

  status: {
    open: 'New',
    acknowledged: 'Seen',
    resolved: 'Handled',
    false_positive: 'Not a problem',
  },

  warnings: {
    title: 'Warnings',
    lead: 'Things CyberTron noticed that might need you.',
    tabNew: 'New',
    tabAll: 'All',
    filterLabel: 'Show warnings',
    groups: { today: 'Today', yesterday: 'Yesterday', earlier: 'Earlier' },
    emptyNewTitle: 'All clear',
    emptyAllTitle: 'No warnings yet',
    emptyNew: 'Nothing new. CyberTron will let you know here if anything looks wrong.',
    emptyAll: 'No warnings yet. That’s good news.',
    alwaysWarn: 'Always warn me',
    thisIsFine: 'This is fine',
    thisIsFineLong: 'This is fine — stop warning me',
    markSeen: 'Mark as seen',
    markHandled: 'Mark as handled',
    reopen: 'Mark as new',
    whatIsThis: 'What happened?',
    whatToDo: 'What should I do?',
    onDevice: (name) => `Seen on ${name}`,
    // Alert aggregation: one warning per ongoing activity, counted.
    seenTimes: (n, ago) => `Seen ${n.toLocaleString('en')} times · last ${ago}`,
    tech: {
      detectedBy: 'Detected by',
      confidence: 'Confidence',
      from: 'From',
      to: 'To',
      reason: 'Reason',
      verdict: 'Verdict',
      id: 'Warning ID',
      time: 'Time',
      lastSeen: 'Last seen',
    },
  },

  tier: {
    rules: 'Rules',
    ml: 'AI model',
    anomaly: 'Unusual behaviour',
    none: 'Not checked',
  },

  // Per-kind wording. `headline(src, dst)` gets resolved plain-language names.
  kinds: {
    port_scan: {
      headline: (src, dst) => `Port scan from ${src} to ${dst}`,
      explain:
        'A port scan is when a computer knocks on many doors to see which are open — attackers do this to find a way in.',
      todo:
        'If you or someone at home was running a network tool, this is fine. Otherwise, make sure the device being scanned is up to date and has a strong password.',
    },
    network_sweep: {
      headline: (src) => `${cap(src)} checked many devices on your network`,
      explain:
        'A network sweep is when one computer tries to reach lots of devices one after another, usually to map out what is there.',
      todo:
        'This is common for printers and smart-home hubs looking for each other. If the computer doing it is unfamiliar, keep an eye on it.',
    },
    dos: {
      headline: (src, dst) => `Possible flood attack from ${src} on ${dst}`,
      explain:
        'A flood attack sends far more traffic than normal to overwhelm a device or service so it stops working.',
      todo:
        'If the device feels slow or a service stopped responding, restart it. If this keeps happening, contact your internet provider.',
    },
    ddos: {
      headline: (src, dst) => `Possible flood attack from ${src} on ${dst}`,
      explain:
        'A flood attack sends far more traffic than normal — often from many computers at once — to overwhelm a device or service.',
      todo:
        'If the device feels slow or a service stopped responding, restart it. If this keeps happening, contact your internet provider.',
    },
    brute_force: {
      headline: (src, dst) => `${cap(src)} kept trying passwords to log in to ${dst}`,
      explain:
        'This looks like password guessing: one computer tried to log in over and over in a short time, hoping one of the passwords works.',
      todo:
        'If you don’t recognise the computer trying, change the password on the device being targeted to a long, unique one and turn off remote login if you don’t use it. If it was you and you forgot your password, this is fine.',
    },
    web_attack: {
      headline: (src, dst) => `Possible attack on a website or web service on ${dst}`,
      explain:
        'This looks like someone sending specially crafted requests to a web page or service to break in or steal data.',
      todo:
        'If you run a website or a home server, make sure its software is up to date. If you don’t, this is probably harmless.',
    },
    botnet: {
      headline: (src, dst) => `${cap(src)} may be taking orders from ${dst}`,
      explain:
        'This device keeps contacting the same outside computer on a regular, clockwork schedule. Hijacked devices do this to check in with attackers for instructions (a “botnet”). Some apps also check in regularly, so it can be harmless.',
      todo:
        'If you don’t recognise what the device is talking to, run a virus scan, update the device and change its passwords. If you recognise the app or service, choose “This is fine”.',
    },
    dns_tunnel: {
      headline: (src) => `${cap(src)} made a flood of strange website-name lookups`,
      explain:
        'Every device looks up website names before connecting. This one looked up a very large number of odd, random-looking names under one website in a short time. Malware uses this trick to sneak data out or receive orders while hiding in normal-looking traffic.',
      todo:
        'If you don’t recognise this, run a virus scan on the device and change its passwords. Some security apps check websites this way, so if you use one it may be harmless.',
    },
    exfiltration: {
      headline: (src, dst) => `${cap(src)} uploaded a large amount of data to ${dst}`,
      explain:
        'This device sent a lot of data to an outside computer it hadn’t talked to before, and got almost nothing back. That is what stolen files leaving your home look like — but a new cloud backup or a big upload you started looks the same.',
      todo:
        'If you or someone at home was uploading files or setting up a backup, this is fine. If not, disconnect the device from the internet and run a virus scan.',
    },
    flagged_by_rule: {
      headline: (src, dst) => `Traffic you asked to be warned about: ${src} talked to ${dst}`,
      explain: 'You (or CyberTron’s built-in list) asked to be warned whenever this connection happens.',
      todo:
        'If this was expected, you can turn the rule off in Your rules. Otherwise, check what the device was doing at that time.',
    },
    unusual_activity: {
      headline: (src, dst) => `Unusual activity on ${src}`,
      explain:
        'This connection looked unlike the normal traffic CyberTron has learned. It may be harmless, or it may be something new.',
      // Reason "First time this device used TCP port N" (or "...; new service") from the device baseline.
      explainNewService: (service) =>
        `This device used a service it has never used before${service ? ` (${service})` : ''}. It may be a new app or game, or something you did not set up.`,
      todo:
        'If you recognise it — for example a new app or game — choose “This is fine”. If not, keep an eye on this device.',
    },
    unknown: {
      headline: (src, dst) => `Suspicious connection from ${src} to ${dst}`,
      explain: 'CyberTron flagged this connection as suspicious.',
      todo: 'Look at whether you recognise what the device was doing. If it was expected, choose “This is fine”.',
    },
  },

  // Names for addresses (see people.js).
  people: {
    server: 'your CyberTron server',
    lanDevice: 'a device on your network',
    outside: 'an outside computer',
    unknownDevice: 'one of your devices',
    unknownAddress: 'an unknown computer',
    serverShort: 'CyberTron server',
    ownDevice: (name) => `your device ${name}`,
  },

  promote: {
    warnTitle: 'Always warn me about this?',
    trustTitle: 'Stop warning you about this?',
    whoQuestionWarn: 'Who should CyberTron warn you about?',
    whoQuestionTrust: 'Which computer is fine?',
    whereQuestion: 'Where should this apply?',
    whereAll: 'On all my devices',
    whereOne: (name) => `Only on ${name}`,
    whoOutside: (ip) => `The outside computer ${ip}`,
    whoLan: (ip) => `The device on your network at ${ip}`,
    whoServer: (ip) => `Your CyberTron server (${ip})`,
    whoOwn: (name) => `Your device ${name}`,
    whoSite: (name) => `The website ${name}`,
    resultWarnAll: (who) => `From now on, CyberTron will warn you whenever any of your devices talks to ${who}.`,
    resultWarnOne: (who, dev) => `From now on, CyberTron will warn you whenever ${dev} talks to ${who}.`,
    resultTrustAll: (who) => `From now on, CyberTron will stop warning you about this one address, ${who}, on all your devices.`,
    resultTrustOne: (who, dev) => `From now on, CyberTron will stop warning you about this one address, ${who}, on ${dev}.`,
    cautionServer:
      'This is your own CyberTron server. Warning about it would flag your normal use and fill your list with false alarms.',
    cautionOwn: (name) =>
      `This is your own device, ${name}. Warning about it would flag everything it normally does.`,
    cautionConfirm: 'I understand, warn me anyway',
    trustCaution:
      'Only this one computer is affected — nothing else changes. CyberTron keeps watching it quietly: its connections are still checked and shown in Activity, you just won’t get warnings about it. A computer you’ve told CyberTron to always warn you about will still be warned about.',
    confirmWarn: 'Always warn me',
    confirmTrust: 'Yes, this is fine',
    saving: 'Saving…',
    doneTitle: 'Done',
    doneWarn: 'Your rule is saved. This warning has been marked as handled.',
    doneTrust: 'Your rule is saved. This warning has been marked as not a problem.',
    viewRules: 'See your rules',
    exists: 'You already have this rule, so nothing needed to change.',
    invalid: 'CyberTron couldn’t turn this warning into a rule, because the address isn’t one it can match on.',
    tooBroad:
      'This would cover far more than one computer, so CyberTron can’t mark it as fine. You can still choose “Always warn me”.',
    noAddress: 'This warning has no address to make a rule from.',
  },

  rules: {
    title: 'Your rules',
    lead: 'Your rules decide when CyberTron warns you. “Always warn me” wins over “This is fine”, and anything marked as fine is still checked quietly.',
    add: 'Add a rule',
    empty:
      'You haven’t made any rules yet. When you choose “Always warn me” or “This is fine” on a warning, it appears here. You can also add one yourself.',
    fromWarning: 'From a warning',
    addedByYou: 'Added by you',
    builtIn: 'Built-in',
    builtInTitle: (n) => `Built-in rules (${n})`,
    builtInLead: 'These come with CyberTron and apply to everyone. They can’t be changed.',
    enabledLabel: (sentence) => `Rule on: ${sentence}`,
    remove: 'Delete',
    removeTitle: 'Delete this rule?',
    removeConfirm: 'Delete rule',
    removeBody: (sentence) => `“${sentence}” will no longer apply. You can always add it again later.`,
    sentenceWarn: (target) => `Always warn me about ${target}`,
    sentenceTrust: (target) => `Never warn me about ${target}`,
    targetSite: (v) => `the website ${v}`,
    targetAddress: (v, who) => (who ? `${v} (${who})` : v),
    targetPort: (v, name) => (name ? `connections on port ${v} (${name})` : `connections on port ${v}`),
    fromSide: (target) => `connections from ${target}`,
    scopeAll: 'on all devices',
    scopeOne: (name) => `only on ${name}`,
    added: (ago) => `Added ${ago}`,
    form: {
      title: 'Add a rule',
      intent: 'What should CyberTron do?',
      warn: 'Always warn me',
      warnHint: 'Raise a warning every time this happens.',
      trust: 'This is fine',
      trustHint: 'Stop warning me about this one computer or website. CyberTron still checks it quietly.',
      what: 'What is it about?',
      site: 'Website',
      address: 'Computer address',
      port: 'Port',
      siteLabel: 'Website',
      sitePlaceholder: 'example.com',
      siteHint: 'Just the name, like example.com. Use *.example.com to include every part of the site.',
      addressLabel: 'Computer address (IP)',
      addressPlaceholder: '203.0.113.5',
      addressHint: 'An IP address like 203.0.113.5, or a range like 10.0.0.0/8.',
      addressHintTrust: 'One IP address like 203.0.113.5, or at most a small range like 192.168.1.0/24.',
      siteHintTrust: 'Just the name, like example.com. *.example.com covers every part of that one site.',
      portTrustUnavailable: 'A port can’t be marked as fine, because it would cover every computer in the world. Choose a website or computer address instead.',
      tooBroad:
        'That covers too much to mark as fine — CyberTron would stop warning you about far more than one computer. Use a single address (or at most a range like 192.168.1.0/24) or one website.',
      portLabel: 'Port number',
      portPlaceholder: '23',
      portHint: 'A number from 0 to 65535. For example, 23 is an old, insecure remote-login service.',
      where: 'Where should it apply?',
      whereAll: 'All my devices',
      note: 'Note (optional)',
      notePlaceholder: 'Why you added this rule',
      submit: 'Save rule',
      saving: 'Saving…',
      saved: 'Rule saved.',
      exists: 'You already have this rule.',
      badSite: 'That doesn’t look like a website name. Try something like example.com.',
      badAddress: 'That doesn’t look like a computer address. Try something like 203.0.113.5.',
      badPort: 'Please enter a whole number between 0 and 65535.',
    },
  },

  activity: {
    title: 'Activity',
    lead: 'The most recent connections your devices made.',
    showTech: 'Show technical details',
    hideTech: 'Hide technical details',
    filterLabel: 'Show connections',
    filterAll: 'All',
    packets: (n) => (n == null ? '—' : `${n} ${n === 1 ? 'packet' : 'packets'}`),
    filterFlagged: 'Only flagged',
    empty: 'No activity yet. Connections will show up here once a device is checking in.',
    emptyFlagged: 'No flagged connections. Everything recent looks safe.',
    allowedChip: 'Marked as fine by you',
    allowedTitle: 'You marked this as fine, so CyberTron won’t warn you about it. It still checks it quietly.',
    verdict: {
      benign: 'Looks safe',
      suspicious: 'Suspicious',
      malicious: 'Threat',
      unknown: 'Not checked',
    },
    cols: {
      time: 'Time',
      device: 'Device',
      from: 'From',
      to: 'To',
      protocol: 'Protocol',
      app: 'App',
      size: 'Size',
      verdict: 'Result',
      tier: 'Checked by',
      confidence: 'Confidence',
    },
    rowLabel: (from, to, service, size, verdict) => `${from} to ${to}, ${service}, ${size}, ${verdict}`,
    otherService: 'Other connection',
    portService: (p) => `Port ${p}`,
  },

  // Friendly names for well-known services (by nDPI app prefix, then by port).
  services: {
    secureWeb: 'Secure web',
    web: 'Web',
    dns: 'Name lookup',
    ntp: 'Clock sync',
    ssh: 'Remote login',
    telnet: 'Insecure remote login',
    rdp: 'Remote desktop',
    vnc: 'Screen sharing',
    email: 'Email',
    files: 'File sharing',
    ftp: 'File transfer',
    dhcp: 'Network setup',
    mdns: 'Device discovery',
    ping: 'Ping',
    vpn: 'VPN',
    video: 'Video',
    voice: 'Calls',
    quic: 'Secure web',
    printer: 'Printing',
    smartHome: 'Smart home',
    cybertron: 'CyberTron',
  },
};

function cap(s) {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

export { cap };
