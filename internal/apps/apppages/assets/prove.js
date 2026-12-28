'use strict';

// What the pages with a script share: writing a page, calling the service, and walking somebody through proving who
// they are.
//
// The access token lives in this script's memory and is gone with the page. Whatever an answer says is written as
// text. The browser is sent only to an address that an answer gave.
const prove = (() => {
  const SERVICE = '/identity.v1.IdentityService/';
  const WAY = Object.freeze({
    email: 'WAY_EMAIL_CODE', phone: 'WAY_PHONE_CODE', password: 'WAY_PASSWORD', passkey: 'WAY_PASSKEY',
    provider: 'WAY_PROVIDER', company: 'WAY_COMPANY', authenticator: 'WAY_AUTHENTICATOR', recovery: 'WAY_RECOVERY_CODE',
  });
  const USE = Object.freeze({ signIn: 'PROOF_USE_SIGN_IN', session: 'PROOF_USE_SESSION', oneCall: 'PROOF_USE_ONE_CALL' });
  const MORE_PROOF = 'identity.v1.MoreProofNeededDetails';

  // What a screen returns when the person wants the first question again, or another way than this one.
  const AGAIN = Symbol('again');
  const OTHER = Symbol('other');
  const DONE = Symbol('done');

  const INTENT_KEY = 'identity.sign-in';
  const INTENT_MAX = 4096;
  const INTENT_LASTS_MS = 15 * 60 * 1000;

  const FAULT = 'Something went wrong on our side. Try again in a minute.';
  const OFFLINE = 'The service could not be reached. Check your connection and try again.';
  const UNCHECKED = 'The check that you are a person could not load. Check your connection, or use another way.';

  const page = document.getElementById('page');
  const status = document.getElementById('status');

  let token = '';      // The session's access token.
  let person = '';     // How the person who is signed in is known.
  let look = {};       // How the project looks.
  let ahead = 0;       // By how many milliseconds the service's clock is ahead of this device's.
  let brought = null;  // The answer that another site's sign-in sent back with the browser.
  let pending = '';    // The proof of an address to add to the account that signs in next.
  let trouble = '';    // What to say above the first question.
  let request = '';    // The id of the app's request, where there is one.

  // Refused is an answer that says no, in a sentence for a person.
  class Refused extends Error {
    constructor(say, code, details) {
      super(say);
      this.code = code || '';
      this.details = details || [];
    }
  }

  // Lapsed says that the session is over, or too old for what comes next.
  class Lapsed extends Error {}

  // ── Writing a page ───────────────────────────────────────────────────

  // el makes an element. A child that is a string is written as text.
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs || {})) {
      if (value === undefined || value === null || value === false || value === '') continue;
      if (typeof value === 'function') node.addEventListener(name, value);
      else node.setAttribute(name, value === true ? '' : String(value));
    }
    node.append(...children.flat().filter(Boolean));
    return node;
  }

  // sentence gives the service's words a capital and an end.
  function sentence(text) {
    const said = String(text).trim();
    if (!said) return FAULT;
    return said[0].toUpperCase() + said.slice(1) + (/[.!?]$/.test(said) ? '' : '.');
  }

  function say(text) { status.textContent = text; }

  // show puts a screen on the page and leads the keyboard and the screen reader to it.
  function show(title, ...nodes) {
    const head = el('h1', { id: 'title', tabindex: '-1' }, title);
    page.removeAttribute('aria-busy');
    page.replaceChildren(head, ...nodes.flat().filter(Boolean));
    document.title = look.name ? title + ' · ' + look.name : title;
    say('');
    (page.querySelector('input:not([hidden])') || head).focus();
  }

  function wait(title) {
    show(title, el('p', {}, 'One moment.'));
    page.setAttribute('aria-busy', 'true');
    say(title + '. One moment.');
  }

  // ask shows a screen and returns what the work of the button that was pressed returned. Work that is refused leaves
  // the screen as it is, with the reason on it, so nothing has to be typed again.
  //
  // lead is what it says, fields what there is to fill in, submit and work the main button, and others the rest. One
  // of others that stays has work that returns a sentence, and the screen goes on. or sets the others apart from the main
  // one, and auto starts the main work at once.
  function ask({ title, lead = [], fields = [], submit, work, others = [], or = false, auto = false }) {
    return new Promise((resolve, reject) => {
      const wrong = el('p', { id: 'wrong', class: 'wrong', role: 'alert' });
      const about = lead.filter(Boolean).map((part) => (part instanceof Node ? part : el('p', {}, part)));
      if (about.length) about[0].id = 'about';
      let busy = false;

      const run = async (does, stays) => {
        if (busy) return;
        busy = true;
        wrong.textContent = '';
        page.setAttribute('aria-busy', 'true');
        say('One moment.');
        try {
          const done = await does();
          if (!stays) {
            resolve(done); // What comes next takes this screen's place.
            return;
          }
          say(done);
        } catch (err) {
          say('');
          if (!(err instanceof Refused)) {
            reject(err);
            return;
          }
          wrong.textContent = sentence(err.message);
          const typed = does === work && page.querySelector('input:not([hidden])');
          if (typed) {
            typed.setAttribute('aria-invalid', 'true');
            typed.setAttribute('aria-describedby', 'wrong');
            typed.focus();
          }
        }
        busy = false;
        page.removeAttribute('aria-busy');
      };

      const button = (other) => el('button', {
        type: 'button', class: other.kind || '', click: () => run(other.work, other.stays),
      }, other.mark, other.label);
      const main = submit && el('button', { type: 'submit', class: 'primary' }, submit);
      const form = submit && el('form', {
        novalidate: true, 'aria-labelledby': 'title',
        submit: (event) => {
          event.preventDefault();
          run(work, false);
        },
      }, fields, wrong, main);

      const rest = others.length > 0 && el('div', { class: 'stack' }, or && el('p', { class: 'or' }, 'or'), others.map(button));
      show(title, about, form || wrong, rest);
      if (!about.length) fields.filter(Boolean).forEach((one) => one.querySelector('input')?.removeAttribute('aria-describedby'));
      if (auto) run(work, false);
    });
  }

  // attempt does work that has no screen of its own. A refusal gets one, with a way on.
  async function attempt(title, work, onward) {
    for (;;) {
      wait(title);
      try {
        return await work();
      } catch (err) {
        if (!(err instanceof Refused)) throw err;
        const chosen = await ask({
          title: 'That did not work',
          lead: [sentence(err.message)],
          others: [{ label: 'Try again', kind: 'primary', work: () => DONE }, onward || { label: 'Start again', work: () => AGAIN }],
        });
        if (chosen !== DONE) return chosen;
      }
    }
  }

  // field is an input with its label.
  function field(id, label, attrs) {
    const input = el('input', { id, name: id, type: 'text', autocapitalize: 'none', spellcheck: 'false', 'aria-describedby': 'about', ...attrs });
    return { input, node: el('div', { class: 'field' }, el('label', { for: id }, label), input) };
  }

  // webAddress reads an address the browser may be sent to: https, or http on this machine by its number.
  function webAddress(text) {
    let url;
    try {
      url = new URL(text);
    } catch {
      return null;
    }
    const near = url.hostname === '127.0.0.1' || url.hostname === '[::1]';
    if (url.username || url.password) return null;
    return url.protocol === 'https:' || (url.protocol === 'http:' && near) ? url : null;
  }

  // go leaves the page, so nothing after it runs.
  function go(address) {
    const url = webAddress(address);
    if (!url) throw new Refused(FAULT);
    location.assign(url.href);
    return new Promise(() => {});
  }

  // mark is somebody's logo, or nothing where it has none or it does not load. The name beside it says whose it is.
  function mark(address) {
    const url = address && webAddress(address);
    if (!url || url.protocol !== 'https:') return null;
    const image = el('img', { class: 'mark', src: url.href, width: 32, height: 32, referrerpolicy: 'no-referrer' });
    image.alt = '';
    image.addEventListener('error', () => image.remove());
    return image;
  }

  // helpLink is where the project's people ask for help: a page, a mailbox, or what the project wrote.
  function helpLink(text) {
    const url = webAddress(text);
    if (url) return el('a', { href: url.href, rel: 'noreferrer' }, 'Help');
    if (/^[^\s@/?&#]+@[^\s@/?&#]+$/.test(text)) return el('a', { href: 'mailto:' + text }, text);
    return el('span', {}, text);
  }

  // whomToAsk is the sentence that says who can help, by the company's own words where it has any.
  function whomToAsk(shown) {
    const company = shown.tenant || {};
    if (company.help) return el('p', {}, 'Ask ' + (company.name || 'your company') + ' for help: ' + company.help);
    if (shown.support) return el('p', {}, 'Ask for help: ', helpLink(shown.support));
    return el('p', {}, 'Ask whoever told you about this app.');
  }

  // paint gives the main buttons the project's colour, and black or white words by which of the two is easier to read.
  function paint(colour) {
    if (!colour || !CSS.supports('color', colour)) return;
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = 1;
    const brush = canvas.getContext('2d');
    if (!brush) return;
    brush.fillStyle = colour;
    brush.fillRect(0, 0, 1, 1);
    const [red, green, blue, solid] = brush.getImageData(0, 0, 1, 1).data;
    if (solid !== 255) return;
    const linear = (part) => (part / 255 <= 0.04045 ? part / 255 / 12.92 : ((part / 255 + 0.055) / 1.055) ** 2.4);
    const light = 0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue);
    const root = document.documentElement.style;
    root.setProperty('--brand', 'rgb(' + red + ' ' + green + ' ' + blue + ')');
    root.setProperty('--on-brand', (light + 0.05) / 0.05 >= 1.05 / (light + 0.05) ? '#000000' : '#ffffff');
  }

  // wear shows whose page this is: the project's, or the company's whose app is opened, with the domain it has
  // verified. The help and the terms under the page are always the project's.
  function wear(shown) {
    look = shown || {};
    paint(look.color);
    const owner = look.tenant || look;
    const brand = document.getElementById('brand');
    const domain = owner.domain ? el('small', { class: 'quiet' }, owner.domain) : null;
    brand.replaceChildren(...[mark(owner.logoUrl), owner.name && el('span', {}, owner.name), domain].filter(Boolean));
    brand.hidden = !brand.childNodes.length;
    const link = (address, label) => (webAddress(address || '') ? el('a', { href: webAddress(address).href, rel: 'noreferrer' }, label) : null);
    const foot = document.getElementById('foot');
    foot.replaceChildren(...[look.support && helpLink(look.support), link(look.termsUrl, 'Terms'), link(look.privacyUrl, 'Privacy')].filter(Boolean));
    foot.hidden = !foot.childNodes.length;
  }

  // dress shows the project's look before anybody has signed in. The page works without it.
  async function dress() {
    try {
      wear((await call('GetLook', {}, { alone: true })).look);
    } catch (err) {
      if (!(err instanceof Refused)) throw err;
    }
  }

  // ── Calling the service ──────────────────────────────────────────────

  function now() { return Date.now() + ahead; }

  // call sends one call and returns its answer. alone leaves the token out, for a call of somebody who signs in.
  async function call(method, message, { alone = false, headers = {} } = {}) {
    const sent = { 'Content-Type': 'application/json', 'Connect-Protocol-Version': '1', ...headers };
    const signed = !alone && token !== '';
    if (signed) sent.Authorization = 'Bearer ' + token;
    let answer;
    let body = null;
    try {
      answer = await fetch(SERVICE + method, {
        method: 'POST', headers: sent, body: JSON.stringify(message),
        credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
      });
      body = await answer.json();
    } catch {
      if (!answer) throw new Refused(OFFLINE, 'unavailable');
    }
    const theirs = Date.parse(answer.headers.get('Date') || '');
    if (theirs) ahead = theirs - Date.now();
    if (answer.ok && body !== null && typeof body === 'object') return body;

    const { code = 'unknown', message: said = '', details = [] } = body !== null && typeof body === 'object' ? body : {};
    // An answer that is not right is "unauthenticated" too, and only FinishProof takes answers.
    if (signed && code === 'unauthenticated' && method !== 'FinishProof') throw new Lapsed('Your sign-in ended. Sign in again.');
    const ours = ['internal', 'unknown', 'unavailable', 'deadline_exceeded', 'data_loss', 'unimplemented'].includes(code);
    throw new Refused(ours ? FAULT : said, code, Array.isArray(details) ? details.map((detail) => detail.type) : []);
  }

  // afresh makes a call that asks for a sign-in of a moment ago, and says so where this one is older.
  async function afresh(method, message) {
    try {
      return await call(method, message);
    } catch (err) {
      if (err instanceof Refused && err.details.includes(MORE_PROOF)) throw new Lapsed('Sign in again to add this to your account.');
      throw err;
    }
  }

  // ── The ways ─────────────────────────────────────────────────────────

  // can says whether this page can have a way used. Apple sends its answer to a page as a form, which this one does not
  // take. A way that this page does not know is one the service learned later.
  function can(option) {
    switch (option.way) {
      case WAY.passkey: return Boolean(window.PublicKeyCredential && navigator.credentials);
      case WAY.provider: return Boolean(option.provider) && option.provider !== 'apple';
      case WAY.company: return Boolean(option.connectionId);
      default: return Object.values(WAY).includes(option.way);
    }
  }

  // press is what the button for a way says.
  function press(option) {
    const to = option.identifierId && option.shown ? ' to ' + option.shown : '';
    switch (option.way) {
      case WAY.email: return to ? 'Send a code' + to : 'Get a code by email';
      case WAY.phone: return option.add ? 'Add a phone number' : to ? 'Send a code' + to : 'Get a code on your phone';
      case WAY.password: return option.add ? 'Set a password' : 'Use your password';
      case WAY.passkey: return option.add ? 'Add a passkey' : 'Use a passkey';
      case WAY.provider: return 'Continue with ' + (option.name || option.provider);
      case WAY.company: return 'Continue with ' + (option.name || 'your company');
      case WAY.authenticator: return option.add ? 'Set up an authenticator app' : 'Use your authenticator app';
      default: return 'Use a recovery code';
    }
  }

  // named is what a way is called in a sentence.
  function named(option) {
    switch (option.way) {
      case WAY.email: return 'a code by email';
      case WAY.phone: return 'a code on your phone';
      case WAY.password: return 'your password';
      case WAY.passkey: return 'a passkey';
      case WAY.provider: return option.name || option.provider || 'another sign-in';
      case WAY.company: return option.name ? 'the sign-in of ' + option.name : 'the sign-in of your company';
      case WAY.authenticator: return 'your authenticator app';
      case WAY.recovery: return 'a recovery code';
      default: return 'something this page does not know';
    }
  }

  // toStart is the message that begins a proof of a way.
  function toStart(option, want, address) {
    return {
      use: want.use, way: option.way, address, identifierId: option.identifierId || '',
      afterProofId: want.after, language: navigator.language,
    };
  }

  const alone = (want) => ({ alone: want.use === USE.signIn });

  // begin does what a way needs before its own screen can be shown. want says what for: its use, the proof it goes on
  // from, and the address that was typed before.
  async function begin(option, want) {
    if (option.add) return beginToAdd(option, want);
    const address = option.identifierId ? '' : want.address;
    switch (option.way) {
      case WAY.password:
        return { option, want, address };
      case WAY.email:
      case WAY.phone:
        if (!option.identifierId && !address) return { option, want, untyped: true };
        return { option, want, address, started: await call('StartProof', toStart(option, want, address), alone(want)) };
      case WAY.provider:
      case WAY.company:
        return beginElsewhere(option, want);
      default:
        return { option, want, started: await call('StartProof', toStart(option, want, ''), alone(want)) };
    }
  }

  // beginToAdd starts adding what the account does not have yet.
  async function beginToAdd(option, want) {
    switch (option.way) {
      case WAY.passkey: return { option, want, adding: await afresh('BeginPasskeyRegistration', {}) };
      case WAY.authenticator: return { option, want, adding: await afresh('BeginTotpSetup', {}) };
      case WAY.phone: return { option, want: { use: USE.oneCall, after: '', address: '' }, untyped: true };
      case WAY.password: return { option, want, unset: true };
      default: throw new Refused('This has to be added in your account first.');
    }
  }

  // beginElsewhere starts a way that is proved on another site. The browser leaves this page for it, and the token goes
  // with the page, so it is always a sign-in.
  async function beginElsewhere(option, want) {
    const after = want.use === USE.signIn ? want.after : '';
    const started = await call('StartProof', {
      use: USE.signIn, way: option.way, provider: option.provider || '', connectionId: option.connectionId || '',
      address: want.address, redirectUri: location.origin + location.pathname, afterProofId: after, language: navigator.language,
    }, { alone: true });
    const there = webAddress(started.redirectUrl || '');
    // An OpenID provider gives the state back by this name, a SAML one by the other.
    const state = there && (there.searchParams.get('state') || there.searchParams.get('RelayState'));
    if (!state) throw new Refused(FAULT);
    keepIntent({ state, proofId: started.proofId, request, pending, until: Date.now() + INTENT_LASTS_MS });
    return { option, want, there: there.href };
  }

  // finish shows the screen of a way that was begun, and returns what the service answered.
  function finish(begun, several) {
    const away = several ? { label: 'Use another way', kind: 'link', work: () => OTHER } : { label: 'Start again', kind: 'link', work: () => AGAIN };
    if (begun.there) return go(begun.there);
    if (begun.untyped) return typeAddress(begun, away, several);
    if (begun.unset) return setPassword(away);
    if (begun.adding) return begun.option.way === WAY.passkey ? addPasskey(begun, away) : addAuthenticator(begun, away);
    switch (begun.option.way) {
      case WAY.password: return password(begun, away);
      case WAY.passkey: return passkey(begun, away);
      default: return code(begun, away);
    }
  }

  // typeAddress asks for an address or a number that the page is not told, then goes on with it.
  async function typeAddress({ option, want }, away, several) {
    const phone = option.way === WAY.phone;
    const where = option.shown && !option.identifierId ? 'Your address at ' + option.shown : '';
    const typed = field('address', phone ? 'Phone number' : where || 'Email address', {
      type: phone ? 'tel' : 'email', autocomplete: phone ? 'tel' : 'email',
    });
    const countries = (option.phoneCallingCodes || []).map((digits) => '+' + digits);
    const lead = phone
      ? 'We send a code to it. Start with the country code, such as +1 555 0100.'
      : 'We send a code to it.';
    const begun = await ask({
      title: phone ? (option.add ? 'Add your phone number' : 'What is your phone number?') : 'What is your email address?',
      lead: [lead, countries.length ? 'It has to be a number that starts with ' + either(countries) + '.' : ''],
      fields: [typed.node],
      submit: 'Send a code',
      work: () => {
        const address = typed.input.value.trim();
        if (!address) throw new Refused(phone ? 'Type your phone number' : 'Type your email address');
        return begin({ ...option, add: false }, { ...want, address });
      },
      others: [away],
    });
    if (begun === OTHER || begun === AGAIN) return begun;
    const answer = await finish(begun, several);
    if (!option.add || !answer.proved) return answer;
    return attempt('Adding your phone number', async () => {
      await afresh('AddIdentifier', { proofId: answer.proofId, use: 'IDENTIFIER_USE_SIGN_IN' });
      return { added: true };
    });
  }

  // code asks for the code that was sent, or that an app or a list of the person's has.
  function code({ option, want, address, started }, away) {
    const recovery = option.way === WAY.recovery;
    const typed = field('code', recovery ? 'Recovery code' : 'Code', {
      class: 'code', autocomplete: recovery ? 'off' : 'one-time-code', inputmode: recovery ? '' : 'numeric',
    });
    let proofId = started.proofId;
    let sent = started.codeSent;
    const another = {
      label: 'Send a new code', kind: 'link', stays: true,
      work: async () => {
        const seconds = Math.ceil((Date.parse(sent.sendAgainAt || '') - now()) / 1000);
        if (seconds > 0) throw new Refused('You can ask for a new code in ' + seconds + (seconds === 1 ? ' second' : ' seconds'));
        const next = await call('StartProof', toStart(option, want, address), alone(want));
        proofId = next.proofId;
        sent = next.codeSent || sent;
        return 'We sent a new code. The one before it no longer works.';
      },
    };
    let title = 'Enter a recovery code';
    let lead = ['Use one of the codes you kept when you set up your second step. Each works once.'];
    if (option.way === WAY.authenticator) {
      title = 'Enter the code of your authenticator app';
      lead = ['Open the app on your phone. It shows a new code every half minute.'];
    }
    if (sent) {
      title = option.way === WAY.phone ? 'Look at your phone' : 'Look at your email';
      lead = ['We sent a code to ' + sent.shown + '.' + (sent.from ? ' It comes from ' + sent.from + '.' : '')];
    }
    return ask({
      title, lead,
      fields: [typed.node],
      submit: 'Continue',
      work: () => {
        const answer = recovery ? typed.input.value.trim() : typed.input.value.replace(/[\s-]/g, '');
        if (!answer) throw new Refused('Type the code');
        return call('FinishProof', { proofId, code: answer }, alone(want));
      },
      others: sent ? [another, away] : [away],
    });
  }

  function password({ option, want, address }, away) {
    const typed = field('password', 'Password', { type: 'password', autocomplete: 'current-password' });
    // A password manager finds by this whose password it is.
    const whose = el('input', { type: 'text', name: 'username', autocomplete: 'username', value: address, hidden: true });
    const check = humanCheck();
    return ask({
      title: 'Enter your password',
      lead: [address && 'For ' + address + '.'],
      fields: [whose, typed.node, check.node],
      submit: 'Continue',
      work: async () => {
        if (!typed.input.value) throw new Refused('Type your password');
        const headers = await check.headers();
        return call('FinishProof', { start: toStart(option, want, address), password: typed.input.value }, { ...alone(want), headers });
      },
      others: [away],
    });
  }

  // setPassword has a link mailed to somebody who has no password. The first one is set where that link leads, and the
  // sign-in goes on here from its beginning.
  async function setPassword(away) {
    const typed = field('address', 'Email address', { type: 'email', autocomplete: 'email' });
    const sent = await ask({
      title: 'Set a password',
      lead: ['Type an email address of your account. We send a link to it, and you set your password there.'],
      fields: [typed.node],
      submit: 'Send the link',
      work: async () => {
        const email = typed.input.value.trim();
        if (!email) throw new Refused('Type your email address');
        const { askAdmin } = await call('RequestPasswordReset', { email }, { alone: true });
        if (askAdmin) throw new Refused('No link goes to this address, as its mailbox opens with this sign-in. Ask an admin of your company for help');
        return { email };
      },
      others: [away],
    });
    if (!sent.email) return sent;
    return ask({
      title: 'Look at your email',
      lead: ['If ' + sent.email + ' is an address of your account, a link is on its way to it. Set your password there, then go on here.'],
      others: [{ label: 'Go on', kind: 'primary', work: () => AGAIN }, away],
    });
  }

  let loading = null;

  // load fetches the script of the host's check, once.
  function load(address) {
    loading = loading || new Promise((resolve, reject) => {
      const failed = () => {
        loading = null;
        reject(new Refused(UNCHECKED));
      };
      document.head.append(el('script', { src: address, async: true, load: resolve, error: failed }));
    });
    return loading;
  }

  // humanCheck is the check that a person is there, where the host asks for one before a password is tried.
  function humanCheck() {
    const { captchaProvider: provider, captchaKey: key, captchaScript: origin } = page.dataset;
    if (!provider) return { node: null, headers: async () => ({}) };
    const node = el('div', {});
    let solved = '';
    let widget;
    const draw = async () => {
      if (provider !== 'turnstile' || !origin) throw new Refused(UNCHECKED);
      await load(origin + '/turnstile/v0/api.js?render=explicit');
      if (widget !== undefined) return;
      const lost = () => { solved = ''; };
      widget = window.turnstile.render(node, {
        sitekey: key, size: matchMedia('(max-width: 380px)').matches ? 'compact' : 'flexible',
        callback: (answer) => { solved = answer; }, 'expired-callback': lost, 'error-callback': lost,
      });
    };
    draw().catch(() => {}); // Asked for again, and answered for, when the password is sent.
    const headers = async () => {
      await draw();
      if (!solved) throw new Refused('Wait for the check that you are a person, then press Continue');
      const answer = solved;
      solved = '';
      window.turnstile.reset(widget); // An answer works once.
      const issued = await call('IssueAssuranceToken', { platform: 'web', webToken: answer }, { alone: true });
      return { 'X-Assurance-Token': issued.assuranceToken || '' };
    };
    return { node, headers };
  }

  // ── Passkeys ─────────────────────────────────────────────────────────

  function toBytes(text) {
    const plain = atob(String(text).replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(plain, (letter) => letter.charCodeAt(0));
  }

  function toText(buffer) {
    const letters = Array.from(new Uint8Array(buffer), (byte) => String.fromCharCode(byte)).join('');
    return btoa(letters).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // withKey asks the browser for a passkey, and says it in words where there was none.
  async function withKey(asks) {
    try {
      const key = await asks();
      if (key) return key;
    } catch (err) {
      if (err instanceof DOMException && err.name === 'InvalidStateError') throw new Refused('This device has a passkey for this account already');
    }
    throw new Refused('No passkey was used. Try again, or use another way');
  }

  function passkey({ want, started }, away) {
    const { publicKey } = JSON.parse(started.passkeyOptionsJson);
    publicKey.challenge = toBytes(publicKey.challenge);
    publicKey.allowCredentials = (publicKey.allowCredentials || []).map((known) => ({ ...known, id: toBytes(known.id) }));
    return ask({
      title: 'Use a passkey',
      lead: ['Your browser asks you for it. It may be your face, your finger, or the lock of this device.'],
      submit: 'Use a passkey',
      auto: true,
      work: async () => {
        const key = await withKey(() => navigator.credentials.get({ publicKey }));
        const { authenticatorData, clientDataJSON, signature, userHandle } = key.response;
        const passkeyJson = JSON.stringify({
          id: key.id, rawId: toText(key.rawId), type: key.type,
          response: {
            authenticatorData: toText(authenticatorData), clientDataJSON: toText(clientDataJSON),
            signature: toText(signature), userHandle: userHandle ? toText(userHandle) : null,
          },
        });
        return call('FinishProof', { proofId: started.proofId, passkeyJson }, alone(want));
      },
      others: [away],
    });
  }

  function addPasskey({ adding }, away) {
    const { publicKey } = JSON.parse(adding.optionsJson);
    publicKey.challenge = toBytes(publicKey.challenge);
    publicKey.user.id = toBytes(publicKey.user.id);
    publicKey.excludeCredentials = (publicKey.excludeCredentials || []).map((known) => ({ ...known, id: toBytes(known.id) }));
    return ask({
      title: 'Add a passkey',
      lead: ['A passkey signs you in with your face, your finger, or the lock of this device.'],
      submit: 'Add a passkey',
      work: async () => {
        const key = await withKey(() => navigator.credentials.create({ publicKey }));
        const credentialJson = JSON.stringify({
          id: key.id, rawId: toText(key.rawId), type: key.type,
          response: {
            attestationObject: toText(key.response.attestationObject), clientDataJSON: toText(key.response.clientDataJSON),
            transports: key.response.getTransports ? key.response.getTransports() : [],
          },
        });
        await afresh('CompletePasskeyRegistration', { challengeId: adding.challengeId, credentialJson });
        return { added: true };
      },
      others: [away],
    });
  }

  // addAuthenticator shows the key of a new authenticator and the codes to keep, and takes the first code it makes.
  function addAuthenticator({ adding }, away) {
    const typed = field('code', 'Code from the app', { class: 'code', autocomplete: 'one-time-code', inputmode: 'numeric' });
    const opens = String(adding.qrCodeUri || '').startsWith('otpauth://');
    return ask({
      title: 'Set up an authenticator app',
      lead: [
        el('p', {}, 'Add this key to an app that makes codes, such as the one that keeps your passwords. Then type the code it shows.'),
        el('p', { class: 'keep' }, (adding.secret || '').replace(/(.{4})(?=.)/g, '$1 ')),
        opens ? el('p', {}, el('a', { href: adding.qrCodeUri }, 'Open it in an app on this device')) : null,
        el('h2', {}, 'Keep these codes'),
        el('p', {}, 'Each one signs you in once if you lose the app. They are shown only now.'),
        el('ul', { class: 'keep' }, (adding.recoveryCodes || []).map((one) => el('li', {}, one))),
      ],
      fields: [typed.node],
      submit: 'Continue',
      work: async () => {
        const answer = typed.input.value.replace(/[\s-]/g, '');
        if (!answer) throw new Refused('Type the code the app shows');
        const { verified } = await afresh('VerifyTotpSetup', { code: answer });
        if (!verified) throw new Refused('That code is not right. Type the one the app shows now');
        return { added: true };
      },
      others: [away],
    });
  }

  // ── From one step to the next ────────────────────────────────────────

  // walk has one of some ways used, and returns what the service answered to it.
  async function walk(offered, want, { title, lead = [], others = [] }) {
    const options = offered.filter(can);
    if (!options.length) {
      return ask({
        title,
        lead: [...lead, 'None of the ways that would do can be used on this page.'],
        others: [{ label: 'Start again', work: () => AGAIN }, ...others],
      });
    }
    const alternatives = options.length + others.length > 1;
    for (;;) {
      const begun = alternatives
        ? await ask({ title, lead, others: [...options.map((option) => ({ label: press(option), mark: mark(option.logoUrl), work: () => begin(option, want) })), ...others] })
        : await attempt(title, () => begin(options[0], want));
      if (!begun.option) return begun;
      const answer = await finish(begun, alternatives);
      if (answer !== OTHER) return answer;
    }
  }

  // settle goes on from an answer until the session is open or has the step, or the person starts again.
  async function settle(answer, use) {
    for (;;) {
      if (answer === AGAIN) return AGAIN;
      if (answer.signedIn) {
        const { accessToken, user = {} } = answer.signedIn;
        token = accessToken;
        person = user.email || user.name || '';
        return DONE;
      }
      if (answer.proved) {
        token = answer.proved.accessToken || token;
        return DONE;
      }
      if (answer.added) return DONE;
      const want = { use, after: answer.proofId || '', address: '' };
      if (answer.next) {
        answer = await walk(answer.next.anyOf || [], want, { title: 'One more step', lead: ['Show in one more way that it is you.'] });
      } else if (answer.pick) {
        answer = await pick(answer, want);
      } else if (answer.unheld) {
        answer = await unheld(answer, want);
      } else {
        throw new Error('an answer of a kind this page does not know');
      }
    }
  }

  // pick asks which of the accounts to open that one address or number opens.
  function pick({ proofId, pick: { accounts = [] } }, want) {
    return ask({
      title: 'Which account?',
      lead: ['What you used opens more than one.'],
      others: [
        ...accounts.map((account) => ({
          label: (account.name || 'Your account') + (account.tenantName ? ' at ' + account.tenantName : ', your own'),
          mark: mark(account.logoUrl || account.pictureUrl),
          work: () => call('FinishProof', { proofId, pickUserId: account.userId }, alone(want)),
        })),
        { label: 'Start again', kind: 'link', work: () => AGAIN },
      ],
    });
  }

  // unheld asks whose account an address is to open, where the service cannot know.
  function unheld({ proofId, unheld: { heldFromBefore, ownSteps = [], joinerWaits } }, want) {
    const make = (label) => ({ label, work: () => call('FinishProof', { proofId, makeAccount: true }, alone(want)) });
    const again = { label: 'Start again', kind: 'link', work: () => AGAIN };
    if (heldFromBefore) {
      return walk(ownSteps.length ? ownSteps[0].anyOf || [] : [], want, {
        title: 'Is this account yours?',
        lead: ['Somebody signed in with this address before your company managed it. If that was you, show it in a way you used then.'],
        others: joinerWaits ? [make('That was not me. Make my account'), again] : [again],
      });
    }
    return ask({
      title: 'Do you have an account here?',
      lead: ['No account has this address yet. If you sign in with another address, sign in with that one, and this one is added.'],
      others: [
        {
          label: 'I have an account', kind: 'primary',
          work: () => {
            pending = proofId;
            trouble = 'Sign in to the account you have. We then add the new address to it.';
            return AGAIN;
          },
        },
        make('Make a new account'),
        again,
      ],
    });
  }

  function either(words) {
    return words.length < 2 ? words.join('') : words.slice(0, -1).join(', ') + ' or ' + words[words.length - 1];
  }

  // first asks who somebody is: by what they sign in with, or by a way that needs nothing typed.
  async function first(want) {
    const found = await attempt('Sign in', () => call('FindWays', {}, { alone: true }));
    if (found === AGAIN) return AGAIN;
    const options = (found.options || []).filter(can);
    const has = (way) => options.some((option) => option.way === way);
    const untyped = options.filter((option) => [WAY.passkey, WAY.provider, WAY.company].includes(option.way));
    const kinds = [];
    if (has(WAY.email) || has(WAY.password)) kinds.push('email address');
    if (has(WAY.phone)) kinds.push('phone number');
    if (has(WAY.password)) kinds.push('username');

    const lead = [trouble];
    trouble = '';
    const buttons = untyped.map((option) => ({ label: press(option), mark: mark(option.logoUrl), work: async () => ({ begun: await begin(option, want) }) }));
    let chosen;
    if (kinds.length) {
      const label = sentence(either(kinds)).slice(0, -1);
      const typed = field('username', label, {
        autocomplete: 'username', type: kinds.length === 1 && has(WAY.email) ? 'email' : 'text',
      });
      chosen = await ask({
        title: 'Sign in',
        lead,
        fields: [typed.node],
        submit: 'Continue',
        work: async () => {
          const address = typed.input.value.trim();
          if (!address) throw new Refused('Type your ' + either(kinds));
          const ways = ((await call('FindWays', { address }, { alone: true })).options || []).filter(can);
          if (!ways.length) throw new Refused('Nobody can sign in here with that. Try something else');
          const next = { ...want, address };
          return ways.length === 1 ? { begun: await begin(ways[0], next) } : { ways, next };
        },
        others: buttons,
        or: true,
      });
    } else if (buttons.length) {
      chosen = await ask({ title: 'Sign in', lead, others: buttons });
    } else {
      return ask({ title: 'Sign in', lead: [...lead, 'Nobody can sign in on this page yet.'], others: [{ label: 'Try again', work: () => AGAIN }] });
    }
    if (chosen.begun) return finish(chosen.begun, false);
    return walk(chosen.ways, chosen.next, { title: 'How do you want to sign in?', lead: ['For ' + chosen.next.address + '.'], others: [{ label: 'Start again', kind: 'link', work: () => AGAIN }] });
  }

  // signIn asks somebody who they are until the service has opened a session for them.
  async function signIn() {
    forget();
    for (;;) {
      const want = { use: USE.signIn, after: '', address: '' };
      const back = brought;
      brought = null;
      const answer = back ? await attempt('Signing you in', () => call('FinishProof', back, { alone: true })) : await first(want);
      if (await settle(answer, USE.signIn) === DONE) break;
    }
    if (!pending) return;
    const proofId = pending;
    pending = '';
    await attempt('Adding your address', () => afresh('AddIdentifier', { proofId, use: 'IDENTIFIER_USE_SIGN_IN' }),
      { label: 'Go on without it', work: () => AGAIN });
  }

  // step has one step proved in the session there is.
  async function step(options, words) {
    const want = { use: USE.session, after: '', address: '' };
    await settle(await walk(options, want, words), USE.session);
  }

  function forget() {
    token = '';
    person = '';
  }

  // again shows a sentence above the first question of the next sign-in.
  function again(text) { trouble = text; }

  // ── What the address brings ──────────────────────────────────────────

  // keepIntent notes what this tab went to another site for. The state it holds shows that the answer which comes back
  // was asked for here.
  function keepIntent(intent) {
    const kept = JSON.stringify(intent);
    try {
      if (kept.length > INTENT_MAX) throw new Error('too long to keep');
      sessionStorage.setItem(INTENT_KEY, kept);
    } catch {
      throw new Refused('This browser cannot keep the sign-in while you are away. Let it store data for this site, or use another way');
    }
  }

  // takeIntent reads that note, once.
  function takeIntent() {
    try {
      const kept = sessionStorage.getItem(INTENT_KEY);
      sessionStorage.removeItem(INTENT_KEY);
      const intent = kept && kept.length <= INTENT_MAX ? JSON.parse(kept) : null;
      return intent && intent.until > Date.now() ? intent : null;
    } catch {
      return null;
    }
  }

  // arrive reads what the address brings and takes every one-time word out of it, before anything else is done. It
  // returns the id of the app's request, or nothing where there is none.
  function arrive() {
    const query = new URLSearchParams(location.search);
    const hash = new URLSearchParams(location.hash.slice(1));
    const only = (from, name) => (from.getAll(name).length === 1 ? from.get(name) : '');
    const intent = takeIntent();
    const state = only(query, 'state') || only(hash, 'state');
    request = only(query, 'request_id');
    if (state || query.has('code') || query.has('error') || hash.has('saml_response')) {
      const mine = intent !== null && intent.state === state;
      request = mine ? intent.request : '';
      if (!mine) {
        trouble = 'That sign-in was not started here, or it took too long. Sign in again.';
      } else if (query.has('error')) {
        trouble = 'That sign-in was canceled or refused. Try again, or use another way.';
        pending = intent.pending;
      } else {
        pending = intent.pending;
        brought = { proofId: intent.proofId, redirect: { state, code: only(query, 'code'), samlResponse: only(hash, 'saml_response') } };
      }
    }
    if (request.length > 128) request = '';
    history.replaceState(null, '', location.pathname + (request ? '?' + new URLSearchParams({ request_id: request }) : ''));
    return request;
  }

  // A page that the browser kept from before has an old session in it.
  addEventListener('pageshow', (event) => { if (event.persisted) location.reload(); });
  addEventListener('pagehide', forget);

  // fail is the last word where something is not as this page knows it.
  function fail() {
    show('This did not work', el('p', {}, FAULT), el('button', { type: 'button', click: () => location.reload() }, 'Load the page again'));
  }

  return Object.freeze({
    Refused, Lapsed, MORE_PROOF,
    again, arrive, ask, attempt, call, dress, either, el, fail, forget, go, mark, named, now, page, sentence, signIn, step, wait, wear,
    webAddress, whomToAsk,
    signedIn: () => token !== '',
    person: () => person,
  });
})();
