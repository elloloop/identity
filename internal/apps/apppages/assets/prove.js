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
  const brand = el('div', { class: 'brand' });  // Whose page this is, on every screen of it.

  let token = '';      // The session's access token.
  let person = {};     // The name and the email address of who is signed in.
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

  // ── Drawings ─────────────────────────────────────────────────────────

  // Each repeats what the words beside it say, so none has words of its own.
  const GLYPHS = Object.freeze({
    alert: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', 'M12 7.5v5', 'M12 16.2v.1'],
    check: ['M5 12.5l4.5 4.5L19 7.5'],
    down: ['M6 9.5l6 6 6-6'],
    key: ['M8 11a5 5 0 1 0 0 10 5 5 0 0 0 0-10z', 'M11.6 12.4 21 3', 'M17 7l3.5 3.5'],
    letter: ['M3.5 6h17v12.5h-17z', 'M4 6.5l8 6.5 8-6.5'],
    lock: ['M6 10.5h12v9.5H6z', 'M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5'],
    next: ['M9.5 6l6 6-6 6'],
    phone: ['M8 3h8a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z', 'M11 17.8h2'],
    person: ['M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8z', 'M4.5 20.5c.8-3.6 3.8-5.5 7.5-5.5s6.7 1.9 7.5 5.5'],
  });

  // The marks of the sites people sign in with, as each draws its own: the side of the drawing, then its parts.
  const LOGOS = Object.freeze({
    google: [48,
      ['#ea4335', 'M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z'],
      ['#4285f4', 'M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z'],
      ['#fbbc05', 'M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z'],
      ['#34a853', 'M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z']],
    microsoft: [21, ['#f25022', 'M1 1h9v9H1z'], ['#7fba00', 'M11 1h9v9h-9z'], ['#00a4ef', 'M1 11h9v9H1z'], ['#ffb900', 'M11 11h9v9h-9z']],
    github: [16, ['', 'M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z']],
    x: [24, ['', 'M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z']],
  });

  function drawing(side, parts, kind) {
    const make = (tag, attrs) => {
      const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
      for (const [name, value] of Object.entries(attrs)) if (value) node.setAttribute(name, value);
      return node;
    };
    const whole = make('svg', { class: kind, viewBox: '0 0 ' + side + ' ' + side, 'aria-hidden': 'true' });
    whole.append(...parts.map(([fill, d]) => make('path', { fill, d })));
    return whole;
  }

  function glyph(name) { return drawing(24, GLYPHS[name].map((d) => ['', d]), 'glyph'); }

  // badge stands for somebody or something: by its logo, or by a drawing or the first letter of its name where it has
  // none or it does not load.
  function badge(name, { logo = '', instead = [...(name || '?')][0].toUpperCase() } = {}) {
    return el('span', { class: 'badge', 'aria-hidden': 'true' }, mark(logo, instead) || instead);
  }

  // care is a banner that asks for care.
  function care(...lines) {
    return el('div', { class: 'care' }, glyph('alert'), el('div', {}, lines.map((line) => el('p', {}, line))));
  }

  // account says who is signed in, with the way to be somebody else.
  function account(click) {
    const who = person.email || person.name;
    return el('div', { class: 'account' }, who && badge(who), who && el('span', { class: 'name', dir: 'auto' }, who),
      el('button', { type: 'button', class: 'link', click }, 'Switch ', el('span', { class: 'unseen' }, 'account')));
  }

  // join puts somebody's badge before the mark of whose page it is, with a line between the two.
  function join(other) {
    return el('div', { class: 'joined' }, other, el('i', { 'aria-hidden': 'true' }), brand);
  }

  // show puts a screen on the page: lead says what it is, and does is what the person can do. The keyboard and the screen
  // reader are led to it: to its first field, to its main button where one press does no harm (ready), or else to its
  // title. title is a text, or its parts. other is the badge of who is to be joined with whose page it is.
  function show(title, lead, does, { kind = '', ready = false, other = null } = {}) {
    stay(false);
    const head = el('h1', { id: 'title', tabindex: '-1' }, title);
    const text = head.textContent;
    page.removeAttribute('aria-busy');
    page.className = kind;
    page.replaceChildren(el('div', { class: 'lead' }, other ? join(other) : brand, head, lead), ...[does].filter(Boolean));
    sizes.disconnect();
    met.clear();
    page.querySelectorAll('.full > .lead, .full .part, .full .actions').forEach((one) => sizes.observe(one));
    document.title = look.name && !text.includes(look.name) ? text + ' · ' + look.name : text;
    say('');
    const main = ready && page.querySelector('button.primary');
    if (main) main.setAttribute('aria-describedby', ['title', 'about', 'last'].filter((id) => document.getElementById(id)).join(' '));
    (page.querySelector('.field input') || main || head).focus();
  }

  // stay keeps the top of the card where it is, so that what opens in it moves only what is below.
  function stay(put) {
    const card = page.parentElement;
    const top = put ? getComputedStyle(card).marginBlockStart : '';
    card.style.marginBlockStart = top;
    card.style.setProperty('--top', top);
  }

  // How high the list of a full screen has to be to scroll by itself: four rows of it, with what stands over them.
  const LIST_ROOM = 200;
  // What is above and below the card, and what the card has besides its headline, its list and its buttons.
  const AROUND = 92;

  // fit holds a full screen in the window, where only its list scrolls, if the window has room for that. How much there
  // is depends on the headline, and a stranger's words are in there. Without the room the whole page scrolls under its
  // buttons, so that the list is never squeezed away beside a button that says yes to it. The list fades out at its lower
  // edge only while it is longer than its room.
  function fit() {
    const [lead, buttons] = ['.lead', '.actions'].map((one) => page.querySelector(one)?.offsetHeight || 0);
    const room = () => innerHeight - AROUND - lead - buttons - (parseFloat(page.parentElement.style.marginBlockStart) || 0);
    if (room() < LIST_ROOM) stay(false);
    page.classList.toggle('held', page.classList.contains('full') && innerWidth >= 600 && room() >= LIST_ROOM);
    const list = page.querySelector('.full .flow');
    if (!list) return;
    const at = list.scrollTop;
    list.classList.remove('cut');
    list.classList.toggle('cut', list.scrollHeight > list.clientHeight);
    list.scrollTop = at;
    meet();
  }

  // meet lets the buttons of a full screen stay at the bottom of the window once the first box of its list was in view
  // above them. Until then they are at the end of the page, as a stranger's long name may fill the whole window, and
  // nobody is to say yes beside a list they had no sight of. Without a box it is the first line that counts, but only
  // until there is one: another place may bring the boxes.
  const met = new Set();
  function meet() {
    const [box, line] = ['.full [type="checkbox"]', '.full .line'].map((one) => page.querySelector(one));
    if (!line) return;
    const what = box ? 'box' : 'line';
    const { top, bottom } = (box ? box.closest('.line') : line).getBoundingClientRect();
    if (top >= 0 && bottom <= innerHeight - page.querySelector('.actions').offsetHeight) met.add(what);
    page.classList.toggle('met', met.has(what));
  }
  addEventListener('scroll', meet, { passive: true });

  const sizes = new ResizeObserver(fit); // It hears of a change before that is painted.
  addEventListener('resize', () => {
    stay(false);
    fit();
  });

  // wait says that something takes a while. What is on the page stays there, under a line that moves.
  function wait(title) {
    page.setAttribute('aria-busy', 'true');
    say(title + '. One moment.');
  }

  // ask shows a screen and returns what the work of the button that was pressed returned. Work that is refused leaves
  // the screen as it is, with the reason on it, so nothing has to be typed again.
  //
  // lead stands under the title. body, fields and notes are what there is to read, to fill in and to know. submit and
  // work are the main button, and others the rest, each of a kind: 'primary', the 'second' beside the main one, a 'row' of
  // a list, a 'way' to sign in with above the fields, a 'link' right under the field, the 'account' that is signed in, or
  // else a quiet button under the main one. One that stays has work that returns a sentence, and the screen goes on. auto
  // starts the main work at once, full keeps the buttons in view while the rest scrolls, last is what is to be read
  // right before they are pressed, and other is as in show.
  function ask({ title, lead = [], body = [], fields = [], notes = [], submit, work, others = [], auto = false, full = false, ready = !full, last = '', other = null }) {
    return new Promise((resolve, reject) => {
      const wrong = el('p', { id: 'wrong', role: 'alert' });
      const written = (parts, kind) => parts.flat().filter(Boolean).map((part) => (part instanceof Node ? part : el('p', { class: kind }, part)));
      const about = written(lead);
      const line = about.length > 0 && !(lead.find(Boolean) instanceof Node);
      if (line) about[0].id = 'about';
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
          wrong.scrollIntoView({ block: 'nearest' });
          const typed = does === work && page.querySelector('.field input');
          if (typed) {
            typed.setAttribute('aria-invalid', 'true');
            typed.setAttribute('aria-describedby', 'wrong');
            typed.focus();
          }
        }
        busy = false;
        page.removeAttribute('aria-busy');
      };

      const press = (one) => () => run(one.work, one.stays);
      const of = (kind) => others.filter((one) => (one.kind || 'quiet') === kind);
      const button = (one) => el('button', { type: 'button', class: one.kind || 'quiet', click: press(one) }, one.mark,
        one.kind === 'row' ? [el('span', {}, one.label), glyph('next')] : one.label);

      about.splice(line ? 1 : 0, 0, ...of('account').map((one) => account(press(one))));
      const flow = [
        of('way').length > 0 && el('div', { class: 'ways' }, of('way').map(button), submit && el('p', { class: 'or' }, 'or')),
        written(body), fields, el('div', { class: 'under' }, el('div', { class: 'wrong' }, wrong, glyph('alert')), of('link').map(button)),
        of('row').length > 0 && el('div', { class: 'rows' }, of('row').map(button)),
      ];
      const pressed = [
        of('second').map(button), of('primary').map(button), submit && el('button', { type: 'submit', class: 'primary' }, submit), of('quiet').map(button),
      ].flat().filter(Boolean);
      const does = el(submit ? 'form' : 'div', submit && {
        novalidate: true, 'aria-labelledby': 'title',
        submit: (event) => {
          event.preventDefault();
          run(work, false);
        },
      }, el('div', { class: 'flow' }, flow.flat()), pressed.length > 0 && el('div', { class: 'actions' }, last && el('p', { id: 'last' }, last), pressed), written(notes, 'note'));
      does.className = 'does';
      show(title, about, does, { kind: full ? 'full' : '', ready, other });
      if (!line) fields.forEach((one) => one.querySelector('input')?.removeAttribute('aria-describedby'));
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
          body: ['Try again, or go back a step.'],
          others: [{ label: 'Try again', kind: 'primary', work: () => DONE }, onward || { label: 'Start again', work: () => AGAIN }],
        });
        if (chosen !== DONE) return chosen;
      }
    }
  }

  // labeled is a field with its label above it.
  function labeled(label, input) {
    return el('div', { class: 'field' }, el('label', { for: input.id }, label), input);
  }

  // field is an input with its label.
  function field(id, label, attrs) {
    const input = el('input', { id, name: id, type: 'text', autocapitalize: 'none', spellcheck: 'false', 'aria-describedby': 'about', ...attrs });
    return { input, node: labeled(label, input) };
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

  // mark is somebody's logo, or nothing where it has none, and instead takes its place where it does not load. The name
  // beside it says whose it is.
  function mark(address, instead) {
    const url = address && webAddress(address);
    if (!url || url.protocol !== 'https:') return null;
    const image = el('img', { class: 'mark', src: url.href, width: 44, height: 44, referrerpolicy: 'no-referrer' });
    image.alt = '';
    image.addEventListener('error', () => image.replaceWith(...[instead].filter(Boolean)));
    return image;
  }

  const MAILBOX = /^[^\s@/?&#]+@[^\s@/?&#]+$/;

  // helpLink is where the project's people ask for help: a page, a mailbox, or what the project wrote.
  function helpLink(text) {
    const url = webAddress(text);
    if (url) return el('a', { href: url.href, rel: 'noreferrer' }, 'Help');
    if (MAILBOX.test(text)) return el('a', { href: 'mailto:' + text }, text);
    return el('span', {}, text);
  }

  // whomToAsk is the sentence that says who can help, by the company's own words where it has any.
  function whomToAsk(shown) {
    const company = shown.tenant || {};
    if (company.help) return el('p', {}, 'Ask ' + (company.name || 'your company') + ' for help: ' + company.help);
    if (shown.support) return el('p', {}, 'Ask for help: ', helpLink(shown.support));
    return el('p', {}, 'Ask whoever told you about this app.');
  }

  // wear shows whose page this is: the project's, by its logo or its name, or the company's whose app is opened, by its
  // logo, its name and the domain it has verified. The help and the terms under the page are always the project's.
  // At a host that is nobody's the service still answers with its default project, which that address does not belong to,
  // so the page stays as it came. wear returns the look that may be shown, for whatever else is said of it.
  function wear(shown) {
    if ('nobodys' in page.dataset) return look;
    look = shown || {};
    const owner = look.tenant || look;
    const logo = mark(owner.logoUrl, badge(owner.name));
    brand.replaceChildren(...(owner.name || logo ? [
      logo || badge(owner.name),
      owner.name && el('span', { class: look.tenant ? '' : 'unseen' }, owner.name, ' ', owner.domain && el('small', {}, owner.domain)),
    ] : []).filter(Boolean));
    page.querySelector('.brand').replaceWith(brand);
    const link = (address, label) => (webAddress(address || '') ? el('a', { href: webAddress(address).href, rel: 'noreferrer' }, label) : null);
    const help = MAILBOX.test(look.support || '') ? el('a', { href: 'mailto:' + look.support, title: look.support }, 'Help') : look.support && helpLink(look.support);
    document.getElementById('foot').replaceChildren(
      ...[look.name && el('span', {}, look.name), help, link(look.privacyUrl, 'Privacy'), link(look.termsUrl, 'Terms')].filter(Boolean),
    );
    return look;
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

  // button is how the button for a way looks: its words, and the mark of whose way it is.
  function button(option, kind) {
    const logo = option.way === WAY.provider && LOGOS[option.provider];
    const drawn = {
      [WAY.email]: 'letter', [WAY.passkey]: 'key', [WAY.password]: 'lock', [WAY.phone]: 'phone', [WAY.authenticator]: 'phone',
      [WAY.recovery]: 'lock', [WAY.company]: 'person',
    }[option.way];
    return {
      label: press(option), kind,
      mark: logo ? drawing(logo[0], logo.slice(1), 'glyph logo') : mark(option.logoUrl) || (drawn && glyph(drawn)),
    };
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
    const away = several ? { label: 'Use another way', work: () => OTHER } : { label: 'Start again', work: () => AGAIN };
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
      lead: [lead],
      fields: [typed.node],
      notes: [countries.length ? 'It has to be a number that starts with ' + either(countries) + '.' : ''],
      submit: 'Send a code',
      work: () => {
        const address = typed.input.value.trim();
        if (!address) throw new Refused(phone ? 'Enter your phone number' : 'Enter your email address');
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
      lead = ['We sent a code to ' + sent.shown + '.'];
    }
    return ask({
      title, lead,
      fields: [typed.node],
      submit: 'Continue',
      work: () => {
        const answer = recovery ? typed.input.value.trim() : typed.input.value.replace(/[\s-]/g, '');
        if (!answer) throw new Refused('Enter the code');
        return call('FinishProof', { proofId, code: answer }, alone(want));
      },
      notes: [sent?.from && 'It comes from ' + sent.from + '.'],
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
      fields: [whose, typed.node, check.node].filter(Boolean),
      submit: 'Continue',
      work: async () => {
        if (!typed.input.value) throw new Refused('Enter your password');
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
      lead: ['Enter an email address of your account.'],
      fields: [typed.node],
      notes: ['We send a link to it, and you set your password there.'],
      submit: 'Send the link',
      work: async () => {
        const email = typed.input.value.trim();
        if (!email) throw new Refused('Enter your email address');
        const { askAdmin } = await call('RequestPasswordReset', { email }, { alone: true });
        if (askAdmin) throw new Refused('No link goes to this address, as its mailbox opens with this sign-in. Ask an admin of your company for help');
        return { email };
      },
      others: [away],
    });
    if (!sent.email) return sent;
    return ask({
      title: 'Look at your email',
      lead: ['If ' + sent.email + ' is an address of your account, a link is on its way to it.'],
      body: ['Set your password there, then continue here.'],
      others: [{ label: 'Continue', kind: 'primary', work: () => AGAIN }, away],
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
      lead: ['Your browser asks you for it.'],
      body: ['It may be your face, your finger, or the lock of this device.'],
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
        'Add this key to an app that makes codes, such as the one that keeps your passwords. Then enter the code it shows.',
        el('p', { class: 'keep' }, (adding.secret || '').replace(/(.{4})(?=.)/g, '$1 ')),
        opens ? el('p', {}, el('a', { href: adding.qrCodeUri }, 'Open it in an app on this device')) : null,
      ],
      body: [
        el('h2', {}, el('strong', {}, 'Keep these codes')),
        el('p', {}, 'Each one signs you in once if you lose the app. They are shown only now.'),
        el('ul', { class: 'keep' }, (adding.recoveryCodes || []).map((one) => el('li', {}, one))),
      ],
      fields: [typed.node],
      submit: 'Continue',
      work: async () => {
        const answer = typed.input.value.replace(/[\s-]/g, '');
        if (!answer) throw new Refused('Enter the code the app shows');
        const { verified } = await afresh('VerifyTotpSetup', { code: answer });
        if (!verified) throw new Refused('That code is not right. Enter the one the app shows now');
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
        lead,
        body: ['None of the ways that you need works on this page.'],
        others: [{ label: 'Start again', work: () => AGAIN }, ...others],
      });
    }
    const alternatives = options.length + others.length > 1;
    for (;;) {
      const begun = alternatives
        ? await ask({ title, lead, others: [...options.map((option) => ({ ...button(option, 'row'), work: () => begin(option, want) })), ...others] })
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
        person = { name: user.name || '', email: user.email || '' };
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
          kind: 'row',
          mark: badge(account.tenantName || account.name, { logo: account.logoUrl || account.pictureUrl }),
          work: () => call('FinishProof', { proofId, pickUserId: account.userId }, alone(want)),
        })),
        { label: 'Start again', work: () => AGAIN },
      ],
    });
  }

  // unheld asks whose account an address is to open, where the service cannot know.
  function unheld({ proofId, unheld: { heldFromBefore, ownSteps = [], joinerWaits } }, want) {
    const make = (label) => ({ label, kind: 'row', work: () => call('FinishProof', { proofId, makeAccount: true }, alone(want)) });
    const again = { label: 'Start again', work: () => AGAIN };
    if (heldFromBefore) {
      return walk(ownSteps.length ? ownSteps[0].anyOf || [] : [], want, {
        title: 'Is this account yours?',
        lead: ['Somebody signed in with this address before your company managed it. If that was you, show it in a way you used then.'],
        others: joinerWaits ? [make('That was not me. Make my account'), again] : [again],
      });
    }
    return ask({
      title: 'Do you have an account here?',
      lead: ['No account has this address yet.'],
      body: ['If you have one with another address, sign in with that. We then add this one to it.'],
      others: [
        {
          label: 'I have an account', kind: 'row',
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
  async function first(want, { to, why = '' }) {
    const title = look.name ? 'Sign in to ' + look.name : 'Sign in';
    const found = await attempt(title, () => call('FindWays', {}, { alone: true }));
    if (found === AGAIN) return AGAIN;
    const options = (found.options || []).filter(can);
    const has = (way) => options.some((option) => option.way === way);
    const untyped = options.filter((option) => [WAY.passkey, WAY.provider, WAY.company].includes(option.way));
    const kinds = [];
    if (has(WAY.email) || has(WAY.password)) kinds.push('email address');
    if (has(WAY.phone)) kinds.push('phone number');
    if (has(WAY.password)) kinds.push('username');

    const lead = ['Use your account to ' + to + '.', trouble && care(trouble)];
    trouble = '';
    const buttons = untyped.map((option) => ({ ...button(option, 'way'), work: async () => ({ begun: await begin(option, want) }) }));
    let chosen;
    if (kinds.length) {
      const label = sentence(either(kinds)).slice(0, -1);
      const typed = field('username', label, {
        autocomplete: 'username', type: kinds.length === 1 && has(WAY.email) ? 'email' : 'text',
      });
      chosen = await ask({
        title,
        lead,
        fields: [typed.node],
        submit: 'Continue',
        work: async () => {
          const address = typed.input.value.trim();
          if (!address) throw new Refused('Enter your ' + either(kinds));
          const ways = ((await call('FindWays', { address }, { alone: true })).options || []).filter(can);
          if (!ways.length) throw new Refused('Nobody can sign in here with that. Try something else');
          const next = { ...want, address };
          return ways.length === 1 ? { begun: await begin(ways[0], next) } : { ways, next };
        },
        notes: [why],
        others: buttons,
      });
    } else if (buttons.length) {
      chosen = await ask({ title, lead, notes: [why], others: buttons });
    } else {
      return ask({ title, lead, body: ['Nobody can sign in on this page yet.'], others: [{ label: 'Try again', kind: 'primary', work: () => AGAIN }] });
    }
    if (chosen.begun) return finish(chosen.begun, false);
    return walk(chosen.ways, chosen.next, { title: 'How do you want to sign in?', lead: ['For ' + chosen.next.address + '.'], others: [{ label: 'Start again', work: () => AGAIN }] });
  }

  // signIn asks somebody who they are until the service has opened a session for them. to and why say what for.
  async function signIn(words) {
    forget();
    for (;;) {
      const want = { use: USE.signIn, after: '', address: '' };
      const back = brought;
      brought = null;
      const answer = back ? await attempt('Signing you in', () => call('FinishProof', back, { alone: true })) : await first(want, words);
      if (await settle(answer, USE.signIn) === DONE) break;
    }
    if (!pending) return;
    const proofId = pending;
    pending = '';
    await attempt('Adding your address', () => afresh('AddIdentifier', { proofId, use: 'IDENTIFIER_USE_SIGN_IN' }),
      { label: 'Continue without it', work: () => AGAIN });
  }

  // step has one step proved in the session there is.
  async function step(options, words) {
    const want = { use: USE.session, after: '', address: '' };
    await settle(await walk(options, want, words), USE.session);
  }

  function forget() {
    token = '';
    person = {};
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
    ask({
      title: 'This did not work',
      lead: [FAULT],
      body: ['If it happens again, ask whoever sent you here.'],
      others: [{ label: 'Load the page again', kind: 'primary', work: () => location.reload() }],
    });
  }

  return Object.freeze({
    Refused, Lapsed, MORE_PROOF,
    again, arrive, ask, attempt, badge, call, care, dress, either, el, fail, forget, glyph, go, labeled, named, now, sentence,
    show, signIn, stay, step, wear, webAddress, whomToAsk,
    signedIn: () => token !== '',
    called: (name) => { person = { ...person, name }; },
  });
})();
